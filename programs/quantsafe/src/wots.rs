//! Winternitz one time signature verification, scheme id 1
//! ("WOTS-SHA256-N24-W16").
//!
//! Chain values are SHA-256 outputs truncated to 24 bytes. Each of the 67
//! chains has 15 steps. Every step is a tweakable hash bound to the vault, the
//! nonce, the chain index and the step index, so a chain value from one vault
//! or nonce is useless anywhere else:
//!
//! ```text
//! F(vault, nonce, chain, step, x) =
//!     SHA256("QSW1" || vault || nonce_le || chain || step || x)[0..24]
//! ```
//!
//! The message is the operation digest
//! `SHA256("QSOP" || program_id || vault || nonce_le || SHA256(payload))`,
//! split into 64 base 16 digits (high nibble first) and followed by a 3 digit
//! checksum. Verification walks every signature value to the end of its chain
//! and compares `SHA256("QSPK" || pk_0 || ... || pk_66)` with the vault
//! commitment. On chain, SHA-256 runs through the `sol_sha256` syscall.

use anchor_lang::prelude::*;
use anchor_lang::solana_program::hash::{hash, hashv};

use crate::errors::QuantSafeError;

/// Bytes per chain value.
pub const N: usize = 24;
/// Winternitz parameter (base of the digits).
pub const W: u8 = 16;
/// Steps per chain.
pub const CHAIN_STEPS: u8 = W - 1;
/// Digits taken from the 32 byte digest.
pub const MSG_DIGITS: usize = 64;
/// Checksum digits.
pub const CHECKSUM_DIGITS: usize = 3;
/// Total number of chains.
pub const CHAINS: usize = MSG_DIGITS + CHECKSUM_DIGITS;
/// Signature length in bytes.
pub const SIG_LEN: usize = CHAINS * N;
/// Signature chunk length used by `write_signature`.
pub const SIG_CHUNK_LEN: usize = SIG_LEN / 2;
/// Bitmask value once both signature chunks are written.
pub const SIG_CHUNKS_COMPLETE: u8 = 0b11;
/// Scheme id stored in `Vault.scheme_id` for this scheme.
pub const SCHEME_WOTS_V1: u8 = 1;

/// Domain tag of the chain step function.
pub const CHAIN_TAG: &[u8; 4] = b"QSW1";
/// Domain tag of the public key compression (the commitment).
pub const PK_TAG: &[u8; 4] = b"QSPK";
/// Domain tag of the operation digest.
pub const OP_TAG: &[u8; 4] = b"QSOP";
/// Domain tag of the client side secret key derivation.
pub const SK_TAG: &[u8; 4] = b"QSSK";

/// Length of one chain step input: tag, vault, nonce, chain, step, value.
const STEP_INPUT_LEN: usize = 4 + 32 + 8 + 1 + 1 + N;
const CHAIN_BYTE: usize = 44;
const STEP_BYTE: usize = 45;
const VALUE_OFFSET: usize = 46;

#[cfg(test)]
thread_local! {
    static HASH_CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Reusable chain step input. The tag, vault and nonce prefix is written once
/// and only the chain index, step index and value change per hash, so every
/// step is a single 70 byte syscall.
struct ChainHasher {
    buf: [u8; STEP_INPUT_LEN],
}

impl ChainHasher {
    fn new(vault: &Pubkey, nonce: u64) -> Self {
        let mut buf = [0u8; STEP_INPUT_LEN];
        buf[0..4].copy_from_slice(CHAIN_TAG);
        buf[4..36].copy_from_slice(vault.as_ref());
        buf[36..44].copy_from_slice(&nonce.to_le_bytes());
        Self { buf }
    }

    /// Applies steps `start, start + 1, ..., start + steps - 1` of chain
    /// `chain` to `value` in place.
    fn walk(&mut self, chain: u8, start: u8, steps: u8, value: &mut [u8]) {
        self.buf[CHAIN_BYTE] = chain;
        for step in start..start + steps {
            self.buf[STEP_BYTE] = step;
            self.buf[VALUE_OFFSET..].copy_from_slice(value);
            let out = hash(&self.buf);
            value.copy_from_slice(&out.to_bytes()[..N]);
            #[cfg(test)]
            HASH_CALLS.with(|c| c.set(c.get() + 1));
        }
    }
}

/// Digest a vault operation signature covers.
pub fn op_digest(program_id: &Pubkey, vault: &Pubkey, nonce: u64, payload: &[u8]) -> [u8; 32] {
    let payload_hash = hash(payload).to_bytes();
    hashv(&[
        OP_TAG,
        program_id.as_ref(),
        vault.as_ref(),
        &nonce.to_le_bytes(),
        &payload_hash,
    ])
    .to_bytes()
}

/// Splits a digest into 64 message digits (high nibble first) followed by the
/// 3 digit big endian checksum `sum(15 - m_i)`.
pub fn digits(digest: &[u8; 32]) -> [u8; CHAINS] {
    let mut out = [0u8; CHAINS];
    let mut checksum: u16 = 0;
    for (i, byte) in digest.iter().enumerate() {
        let hi = byte >> 4;
        let lo = byte & 0x0f;
        out[2 * i] = hi;
        out[2 * i + 1] = lo;
        checksum += u16::from(CHAIN_STEPS - hi) + u16::from(CHAIN_STEPS - lo);
    }
    // checksum <= 64 * 15 = 960, which fits in 3 base 16 digits.
    out[MSG_DIGITS] = ((checksum >> 8) & 0x0f) as u8;
    out[MSG_DIGITS + 1] = ((checksum >> 4) & 0x0f) as u8;
    out[MSG_DIGITS + 2] = (checksum & 0x0f) as u8;
    out
}

/// Recomputes the public key commitment from a signature over `digest`.
/// The result equals the vault commitment exactly when the signature is valid
/// for the one time key of (`vault`, `nonce`). Fails only when `sig` is not
/// `SIG_LEN` bytes long.
pub fn recover_commitment(
    vault: &Pubkey,
    nonce: u64,
    digest: &[u8; 32],
    sig: &[u8],
) -> Result<[u8; 32]> {
    require!(sig.len() == SIG_LEN, QuantSafeError::InvalidVaultSignature);
    recover_from_digits(vault, nonce, &digits(digest), sig)
}

/// Verification core: walks each signature value from position `digits[i]`
/// to the end of chain `i`, then compresses the 67 public key values.
fn recover_from_digits(
    vault: &Pubkey,
    nonce: u64,
    digits: &[u8; CHAINS],
    sig: &[u8],
) -> Result<[u8; 32]> {
    require!(sig.len() == SIG_LEN, QuantSafeError::InvalidVaultSignature);
    let mut hasher = ChainHasher::new(vault, nonce);
    // Heap buffer holding "QSPK" || pk_0 || ... || pk_66, filled in place.
    let mut pk = Vec::with_capacity(PK_TAG.len() + SIG_LEN);
    pk.extend_from_slice(PK_TAG);
    pk.extend_from_slice(sig);
    for (i, &d) in digits.iter().enumerate() {
        let start = PK_TAG.len() + i * N;
        hasher.walk(i as u8, d, CHAIN_STEPS - d, &mut pk[start..start + N]);
    }
    #[cfg(test)]
    HASH_CALLS.with(|c| c.set(c.get() + 1));
    Ok(hash(&pk).to_bytes())
}

/// Client side helpers used by the unit tests. Production clients implement
/// the same derivation in the SDK.
#[cfg(test)]
pub mod client {
    use super::*;

    /// `sk_i = SHA256("QSSK" || seed || nonce_le || i)[0..24]`.
    pub fn secret_key(seed: &[u8; 32], nonce: u64, i: u8) -> [u8; N] {
        let h = hashv(&[SK_TAG, seed, &nonce.to_le_bytes(), &[i]]).to_bytes();
        let mut out = [0u8; N];
        out.copy_from_slice(&h[..N]);
        out
    }

    /// Commitment of the one time key for (`seed`, `vault`, `nonce`).
    pub fn commitment(seed: &[u8; 32], vault: &Pubkey, nonce: u64) -> [u8; 32] {
        let mut hasher = ChainHasher::new(vault, nonce);
        let mut pk = Vec::with_capacity(PK_TAG.len() + SIG_LEN);
        pk.extend_from_slice(PK_TAG);
        for i in 0..CHAINS as u8 {
            let mut x = secret_key(seed, nonce, i);
            hasher.walk(i, 0, CHAIN_STEPS, &mut x);
            pk.extend_from_slice(&x);
        }
        hash(&pk).to_bytes()
    }

    /// Signs `digest` with the one time key for (`seed`, `vault`, `nonce`).
    pub fn sign(seed: &[u8; 32], vault: &Pubkey, nonce: u64, digest: &[u8; 32]) -> Vec<u8> {
        let mut hasher = ChainHasher::new(vault, nonce);
        let d = digits(digest);
        let mut sig = Vec::with_capacity(SIG_LEN);
        for i in 0..CHAINS {
            let mut x = secret_key(seed, nonce, i as u8);
            hasher.walk(i as u8, 0, d[i], &mut x);
            sig.extend_from_slice(&x);
        }
        sig
    }
}

#[cfg(test)]
mod tests {
    use super::client::*;
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    const SEED: [u8; 32] = [0x07; 32];

    fn vault() -> Pubkey {
        Pubkey::new_from_array([0x01; 32])
    }

    #[test]
    fn sign_verify_round_trip() {
        let v = vault();
        for nonce in [0u64, 1, 42, u64::MAX] {
            let digest = op_digest(&crate::ID, &v, nonce, b"payload");
            let sig = sign(&SEED, &v, nonce, &digest);
            let rec = recover_commitment(&v, nonce, &digest, &sig).unwrap();
            assert_eq!(rec, commitment(&SEED, &v, nonce));
        }
    }

    #[test]
    fn tampered_digest_fails() {
        let v = vault();
        let digest = op_digest(&crate::ID, &v, 3, b"withdraw 10");
        let sig = sign(&SEED, &v, 3, &digest);
        let other = op_digest(&crate::ID, &v, 3, b"withdraw 11");
        assert_ne!(
            recover_commitment(&v, 3, &other, &sig).unwrap(),
            commitment(&SEED, &v, 3)
        );
    }

    #[test]
    fn tampered_signature_fails() {
        let v = vault();
        let digest = op_digest(&crate::ID, &v, 0, b"x");
        let good = commitment(&SEED, &v, 0);
        for pos in [0usize, 23, 24, 803, 804, 1607] {
            let mut sig = sign(&SEED, &v, 0, &digest);
            sig[pos] ^= 0x01;
            assert_ne!(recover_commitment(&v, 0, &digest, &sig).unwrap(), good);
        }
    }

    #[test]
    fn wrong_nonce_fails() {
        let v = vault();
        let digest = op_digest(&crate::ID, &v, 5, b"x");
        let sig = sign(&SEED, &v, 5, &digest);
        // Same digest, verified as if for another nonce.
        assert_ne!(
            recover_commitment(&v, 6, &digest, &sig).unwrap(),
            commitment(&SEED, &v, 5)
        );
        assert_ne!(
            recover_commitment(&v, 6, &digest, &sig).unwrap(),
            commitment(&SEED, &v, 6)
        );
        // The digest itself also changes with the nonce.
        assert_ne!(digest, op_digest(&crate::ID, &v, 6, b"x"));
    }

    #[test]
    fn wrong_vault_fails() {
        let v = vault();
        let other = Pubkey::new_from_array([0x02; 32]);
        let digest = op_digest(&crate::ID, &v, 0, b"x");
        let sig = sign(&SEED, &v, 0, &digest);
        assert_ne!(
            recover_commitment(&other, 0, &digest, &sig).unwrap(),
            commitment(&SEED, &v, 0)
        );
    }

    #[test]
    fn wrong_length_rejected() {
        let v = vault();
        let digest = [0u8; 32];
        assert!(recover_commitment(&v, 0, &digest, &[0u8; SIG_LEN - 1]).is_err());
        assert!(recover_commitment(&v, 0, &digest, &[0u8; SIG_LEN + 1]).is_err());
    }

    #[test]
    fn digits_and_checksum() {
        let zero = digits(&[0u8; 32]);
        assert!(zero[..64].iter().all(|&d| d == 0));
        // checksum 960 = 0x3c0
        assert_eq!(&zero[64..], &[3, 12, 0]);
        let full = digits(&[0xff; 32]);
        assert!(full[..64].iter().all(|&d| d == 15));
        assert_eq!(&full[64..], &[0, 0, 0]);
        let mixed = digits(&[0xa5; 32]);
        assert_eq!(&mixed[..2], &[0x0a, 0x05]);
        // sum(15 - d) = 32 * (5 + 10) = 480 = 0x1e0
        assert_eq!(&mixed[64..], &[1, 14, 0]);
    }

    #[test]
    fn worst_case_hash_count() {
        let v = vault();
        let sig = vec![0u8; SIG_LEN];
        // Upper bound: every chain walked from position 0.
        HASH_CALLS.with(|c| c.set(0));
        recover_from_digits(&v, 0, &[0u8; CHAINS], &sig).unwrap();
        let bound = HASH_CALLS.with(|c| c.get());
        println!("worst case chain hashes (all digits zero): {}", bound - 1);
        assert_eq!(bound - 1, 67 * 15);
        assert_eq!(bound - 1, 1005);

        // Largest count any real digest can produce. The checksum digits
        // grow as the message digits shrink, so 1005 is never reached.
        let reachable = (0u32..=960)
            .map(|c| c + 3 * 15 - ((c >> 8) & 15) - ((c >> 4) & 15) - (c & 15))
            .max()
            .unwrap();
        println!("largest chain hash count for a real digest: {reachable}");
        assert_eq!(reachable, 990);

        // The all zero digest reaches that maximum.
        HASH_CALLS.with(|c| c.set(0));
        recover_commitment(&v, 0, &[0u8; 32], &sig).unwrap();
        assert_eq!(HASH_CALLS.with(|c| c.get()) - 1, 990);
    }

    #[test]
    fn fixed_test_vector() {
        let v = vault();
        let payload = b"quantsafe";
        let commit = commitment(&SEED, &v, 0);
        let digest = op_digest(&crate::ID, &v, 0, payload);
        let sig = sign(&SEED, &v, 0, &digest);
        let sig_hash = hash(&sig).to_bytes();
        println!("program_id      = {}", crate::ID);
        println!("commitment(n=0) = {}", hex(&commit));
        println!("digest          = {}", hex(&digest));
        println!("sha256(sig)     = {}", hex(&sig_hash));
        println!("sig[0..24]      = {}", hex(&sig[..24]));
        println!("commitment(n=1) = {}", hex(&commitment(&SEED, &v, 1)));
        assert_eq!(recover_commitment(&v, 0, &digest, &sig).unwrap(), commit);
        assert_eq!(hex(&commit), TV_COMMITMENT);
        assert_eq!(hex(&digest), TV_DIGEST);
        assert_eq!(hex(&sig_hash), TV_SIG_SHA256);
    }

    // Fixed vector shared with the TypeScript client tests.
    const TV_COMMITMENT: &str = "ebd46d0c54d61798d8a0b03d866d1c357d7af468794a55975db9bd536898a2d2";
    const TV_DIGEST: &str = "90c4a9ebc2458491500f5343a6c11b02eebae34e479dd17f13ec31a7b4ced898";
    const TV_SIG_SHA256: &str = "8cf36336be3e8b0a11b593d1367bcf10ebce270e932ac90e7c4e9564375a261e";
}
