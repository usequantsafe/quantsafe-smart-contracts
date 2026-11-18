//! Vault operation envelope and payload types.
//!
//! A vault operation is the Borsh encoding of an `OpEnvelope`. The vault owner
//! signs `wots::op_digest` of those bytes with the one time key for the current
//! nonce. The envelope names the commitment of the key for the next nonce, so
//! every executed operation rotates the vault key.

use anchor_lang::prelude::*;

use crate::schema::{Asset, AssetLimits, RefillRule};

/// Signed content of a vault operation.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, PartialEq, Eq, Debug)]
pub struct OpEnvelope {
    /// Commitment of the one time key that will protect the vault after this
    /// operation. Must be nonzero and differ from the current commitment.
    pub next_commitment: [u8; 32],
    pub op: VaultOp,
}

/// Limits, allowlist, refill rules and session expiry of a spend account.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct PolicyParams {
    pub sol: AssetLimits,
    pub usdc: AssetLimits,
    /// Recipient wallets allowed to receive transfers, at most 8. Empty allows any.
    pub allowlist: Vec<Pubkey>,
    pub refill_sol: RefillRule,
    pub refill_usdc: RefillRule,
    /// Unix time at which the session key stops working. Zero means no expiry.
    pub session_expires_at: i64,
}

/// Operations a vault owner can authorise with a one time signature.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, PartialEq, Eq, Debug)]
pub enum VaultOp {
    /// Sends `amount` of `asset` from the vault to `destination`. For USDC,
    /// `destination` is the wallet that owns the receiving token account.
    Withdraw {
        asset: Asset,
        amount: u64,
        destination: Pubkey,
    },
    /// Opens the next spend account of the vault with a session key and policy.
    OpenSpend {
        session_key: Pubkey,
        label: String,
        handle: Option<String>,
        policy: PolicyParams,
    },
    /// Replaces the policy of a spend account. Window counters are kept.
    UpdatePolicy {
        spend_index: u32,
        policy: PolicyParams,
    },
    /// Replaces the session key of a spend account and its expiry.
    RotateSessionKey {
        spend_index: u32,
        session_key: Pubkey,
        session_expires_at: i64,
    },
    /// Clears the frozen flag of a spend account.
    UnfreezeSpend { spend_index: u32 },
    /// Sweeps a spend account back into the vault and closes it.
    CloseSpend { spend_index: u32 },
    /// Sets or, with `None`, releases the vault handle.
    SetHandle { handle: Option<String> },
    /// Sets or, with `None`, removes the vault guardian.
    SetGuardian { guardian: Option<Pubkey> },
}

/// Kind of a vault operation, reported in `VaultOpExecuted`.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum OpKind {
    Withdraw,
    OpenSpend,
    UpdatePolicy,
    RotateSessionKey,
    UnfreezeSpend,
    CloseSpend,
    SetHandle,
    SetGuardian,
}

/// Why a signed vault operation was consumed without being applied. Each case
/// is a state change between staging and execution: rejecting the operation
/// instead would leave a published one time signature that can only be
/// replaced by signing a second message with the same key.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum SkipReason {
    /// The handle in a `SetHandle` or `OpenSpend` was claimed by someone else.
    HandleTaken,
    /// The vault balance no longer covers a `Withdraw` and its fee.
    InsufficientFunds,
    /// The spend account in an `UnfreezeSpend` is not frozen.
    NotFrozen,
}

impl VaultOp {
    pub fn kind(&self) -> OpKind {
        match self {
            VaultOp::Withdraw { .. } => OpKind::Withdraw,
            VaultOp::OpenSpend { .. } => OpKind::OpenSpend,
            VaultOp::UpdatePolicy { .. } => OpKind::UpdatePolicy,
            VaultOp::RotateSessionKey { .. } => OpKind::RotateSessionKey,
            VaultOp::UnfreezeSpend { .. } => OpKind::UnfreezeSpend,
            VaultOp::CloseSpend { .. } => OpKind::CloseSpend,
            VaultOp::SetHandle { .. } => OpKind::SetHandle,
            VaultOp::SetGuardian { .. } => OpKind::SetGuardian,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::MAX_PAYLOAD_LEN;

    #[test]
    fn largest_open_spend_fits_payload() {
        let env = OpEnvelope {
            next_commitment: [9; 32],
            op: VaultOp::OpenSpend {
                session_key: Pubkey::new_unique(),
                label: "l".repeat(32),
                handle: Some("h".repeat(32)),
                policy: PolicyParams {
                    sol: AssetLimits {
                        per_tx: 1,
                        daily: 2,
                        weekly: 3,
                    },
                    usdc: AssetLimits {
                        per_tx: 1,
                        daily: 2,
                        weekly: 3,
                    },
                    allowlist: (0..8).map(|_| Pubkey::new_unique()).collect(),
                    refill_sol: RefillRule {
                        target_balance: 1,
                        max_per_refill: 1,
                        max_per_day: 1,
                    },
                    refill_usdc: RefillRule {
                        target_balance: 1,
                        max_per_refill: 1,
                        max_per_day: 1,
                    },
                    session_expires_at: 1,
                },
            },
        };
        let bytes = env.try_to_vec().unwrap();
        println!("largest OpenSpend payload: {} bytes", bytes.len());
        assert!(bytes.len() <= MAX_PAYLOAD_LEN);
        assert_eq!(OpEnvelope::try_from_slice(&bytes).unwrap(), env);
    }

    #[test]
    fn withdraw_encoding_is_stable() {
        let env = OpEnvelope {
            next_commitment: [0xab; 32],
            op: VaultOp::Withdraw {
                asset: Asset::Usdc,
                amount: 5,
                destination: Pubkey::new_from_array([3; 32]),
            },
        };
        let bytes = env.try_to_vec().unwrap();
        // 32 commitment + 1 variant + 1 asset + 8 amount + 32 destination
        assert_eq!(bytes.len(), 74);
        assert_eq!(bytes[32], 0);
        assert_eq!(bytes[33], 1);
        assert_eq!(&bytes[34..42], &5u64.to_le_bytes());
    }

    #[test]
    fn trailing_bytes_rejected() {
        let env = OpEnvelope {
            next_commitment: [1; 32],
            op: VaultOp::SetGuardian { guardian: None },
        };
        let mut bytes = env.try_to_vec().unwrap();
        bytes.push(0);
        assert!(OpEnvelope::try_from_slice(&bytes).is_err());
    }
}
