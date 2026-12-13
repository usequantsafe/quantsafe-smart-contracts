//! Events emitted by the `quantsafe` program. Indexers and the API read these
//! to build balances, statements and notifications.

use anchor_lang::prelude::*;

use crate::ops::{OpEnvelope, OpKind, SkipReason};
use crate::schema::{AccountKind, Asset};

#[event]
pub struct ConfigInitialized {
    pub admin: Pubkey,
    pub usdc_mint: Pubkey,
    pub treasury: Pubkey,
    pub fee_bps: u16,
    pub fee_cap_sol: u64,
    pub fee_cap_usdc: u64,
    pub vault_cap_sol: u64,
    pub vault_cap_usdc: u64,
    pub timestamp: i64,
}

#[event]
pub struct ConfigUpdated {
    pub admin: Pubkey,
    pub treasury: Pubkey,
    pub fee_bps: u16,
    pub fee_cap_sol: u64,
    pub fee_cap_usdc: u64,
    pub vault_cap_sol: u64,
    pub vault_cap_usdc: u64,
    pub timestamp: i64,
}

#[event]
pub struct PauseChanged {
    pub admin: Pubkey,
    pub deposits_paused: bool,
    pub spend_paused: bool,
    pub timestamp: i64,
}

#[event]
pub struct AdminProposed {
    pub admin: Pubkey,
    pub proposed_admin: Pubkey,
    pub timestamp: i64,
}

#[event]
pub struct AdminProposalCancelled {
    pub admin: Pubkey,
    pub cancelled_admin: Pubkey,
    pub timestamp: i64,
}

#[event]
pub struct AdminAccepted {
    pub previous_admin: Pubkey,
    pub admin: Pubkey,
    pub timestamp: i64,
}

#[event]
pub struct VaultCreated {
    pub vault: Pubkey,
    pub vault_id: [u8; 32],
    pub commitment: [u8; 32],
    pub kind: AccountKind,
    pub handle: Option<String>,
    pub guardian: Option<Pubkey>,
    pub payer: Pubkey,
    pub timestamp: i64,
}

#[event]
pub struct Deposited {
    pub vault: Pubkey,
    pub depositor: Pubkey,
    pub asset: Asset,
    pub amount: u64,
    pub timestamp: i64,
}

/// A vault operation was staged. `envelope` is the decoded payload, so anyone
/// can see exactly what the signature will authorise.
#[event]
pub struct OpStaged {
    pub vault: Pubkey,
    pub stager: Pubkey,
    pub nonce: u64,
    pub kind: OpKind,
    pub envelope: OpEnvelope,
    pub timestamp: i64,
}

#[event]
pub struct OpCancelled {
    pub vault: Pubkey,
    pub stager: Pubkey,
    pub nonce: u64,
    pub kind: OpKind,
    pub timestamp: i64,
}

/// A signature chunk was written to a staged operation. Indexers can track
/// upload progress and know when both chunks are ready.
#[event]
pub struct SignatureWritten {
    pub vault: Pubkey,
    pub stager: Pubkey,
    pub nonce: u64,
    pub chunk: u8,
    pub chunks_complete: bool,
    pub timestamp: i64,
}

/// A signed vault operation was executed. `nonce` is the nonce it consumed.
#[event]
pub struct VaultOpExecuted {
    pub vault: Pubkey,
    pub nonce: u64,
    pub kind: OpKind,
    pub next_commitment: [u8; 32],
    pub timestamp: i64,
}

/// A signed vault operation was consumed without being applied, because
/// chain state changed between staging and execution in a way the signer
/// could not prevent. The vault still rotated to the next one time key, so
/// the published signature can never be used again. `nonce` is the nonce it
/// consumed.
#[event]
pub struct VaultOpSkipped {
    pub vault: Pubkey,
    pub nonce: u64,
    pub kind: OpKind,
    pub reason: SkipReason,
    pub next_commitment: [u8; 32],
    pub timestamp: i64,
}

#[event]
pub struct Withdrawn {
    pub vault: Pubkey,
    pub asset: Asset,
    pub amount: u64,
    pub fee: u64,
    pub destination: Pubkey,
    pub timestamp: i64,
}

#[event]
pub struct SpendOpened {
    pub vault: Pubkey,
    pub spend: Pubkey,
    pub index: u32,
    pub session_key: Pubkey,
    pub session_expires_at: i64,
    pub label: String,
    pub handle: Option<String>,
    pub timestamp: i64,
}

#[event]
pub struct PolicyUpdated {
    pub vault: Pubkey,
    pub spend: Pubkey,
    pub index: u32,
    pub session_expires_at: i64,
    pub timestamp: i64,
}

#[event]
pub struct SessionKeyRotated {
    pub vault: Pubkey,
    pub spend: Pubkey,
    pub index: u32,
    pub session_key: Pubkey,
    pub session_expires_at: i64,
    pub timestamp: i64,
}

#[event]
pub struct SpendFrozen {
    pub vault: Pubkey,
    pub spend: Pubkey,
    pub by: Pubkey,
    pub timestamp: i64,
}

#[event]
pub struct SpendUnfrozen {
    pub vault: Pubkey,
    pub spend: Pubkey,
    pub timestamp: i64,
}

/// A spend account was closed. `sol_swept` is the balance above rent;
/// the rent of the spend, policy, token and handle accounts also returns to
/// the vault.
#[event]
pub struct SpendClosed {
    pub vault: Pubkey,
    pub spend: Pubkey,
    pub index: u32,
    pub sol_swept: u64,
    pub usdc_swept: u64,
    pub timestamp: i64,
}

#[event]
pub struct SpendTransfer {
    pub spend: Pubkey,
    pub vault: Pubkey,
    pub asset: Asset,
    pub amount: u64,
    pub fee: u64,
    /// Recipient wallet. For USDC, the owner of the receiving token account.
    pub recipient: Pubkey,
    /// x402 payment id or any other 32 byte reference. Zeros when unused.
    pub reference: [u8; 32],
    pub timestamp: i64,
}

#[event]
pub struct Refilled {
    pub vault: Pubkey,
    pub spend: Pubkey,
    pub asset: Asset,
    pub amount: u64,
    pub timestamp: i64,
}

#[event]
pub struct HandleChanged {
    /// Account the handle resolves to: the vault or one of its spend accounts.
    pub target: Pubkey,
    pub vault: Pubkey,
    pub old_handle: Option<String>,
    pub new_handle: Option<String>,
    pub timestamp: i64,
}

#[event]
pub struct GuardianChanged {
    pub vault: Pubkey,
    pub old_guardian: Option<Pubkey>,
    pub new_guardian: Option<Pubkey>,
    pub timestamp: i64,
}

/// A protocol fee was paid to the treasury.
#[event]
pub struct FeeCharged {
    /// Vault or spend account the fee was paid from.
    pub payer: Pubkey,
    pub asset: Asset,
    pub amount: u64,
    pub treasury: Pubkey,
    pub timestamp: i64,
}
