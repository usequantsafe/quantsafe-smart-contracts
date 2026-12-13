//! Account layouts, shared enums, seeds and limits for the `quantsafe` program.

use anchor_lang::prelude::*;

use crate::errors::QuantSafeError;

// ---------------------------------------------------------------------------
// PDA seeds
// ---------------------------------------------------------------------------

pub const CONFIG_SEED: &[u8] = b"config";
pub const VAULT_SEED: &[u8] = b"vault";
pub const SPEND_SEED: &[u8] = b"spend";
pub const POLICY_SEED: &[u8] = b"policy";
pub const HANDLE_SEED: &[u8] = b"handle";
pub const PENDING_OP_SEED: &[u8] = b"op";

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// Highest fee rate the admin may set, in basis points (1%).
pub const MAX_FEE_BPS: u16 = 100;
/// Basis point denominator.
pub const BPS_DENOMINATOR: u128 = 10_000;
/// Longest handle, in bytes (handles are ASCII, so bytes equal characters).
pub const MAX_HANDLE_LEN: usize = 32;
/// Shortest handle, in bytes.
pub const MIN_HANDLE_LEN: usize = 3;
/// Longest spend account label, in bytes.
pub const MAX_LABEL_LEN: usize = 32;
/// Most recipients a policy allowlist can hold.
pub const MAX_ALLOWLIST: usize = 8;
/// Most spend accounts a vault may have open at the same time.
pub const MAX_OPEN_SPENDS: u32 = 16;
/// Largest staged operation payload, in bytes.
pub const MAX_PAYLOAD_LEN: usize = 640;
/// Length of the day window used by spend limits and refills, in seconds.
pub const DAY_SECONDS: i64 = 86_400;
/// Length of the week window used by spend limits, in seconds.
pub const WEEK_SECONDS: i64 = 604_800;
/// Number of supported assets.
pub const ASSET_COUNT: usize = 2;

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

/// Assets a vault or spend account can hold.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, Debug, InitSpace)]
pub enum Asset {
    /// Native SOL, held as lamports above the account's rent exempt minimum.
    Sol,
    /// The USDC mint recorded in `Config.usdc_mint`, held in the account's
    /// associated token account.
    Usdc,
}

impl Asset {
    /// Position of the asset in per asset counter arrays.
    pub fn index(self) -> usize {
        match self {
            Asset::Sol => 0,
            Asset::Usdc => 1,
        }
    }
}

/// What a vault is used for. Informational only; it does not change any rule.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, Debug, InitSpace)]
pub enum AccountKind {
    Personal,
    Agent,
    Organization,
}

// ---------------------------------------------------------------------------
// Accounts
// ---------------------------------------------------------------------------

/// Global program settings. Seeds: `["config"]`.
#[account]
#[derive(InitSpace)]
pub struct Config {
    /// Key allowed to change fees, caps, the treasury and the pause flags.
    /// It has no authority over any vault, spend account or policy.
    pub admin: Pubkey,
    /// Key proposed as the next admin, waiting for `accept_admin`.
    pub pending_admin: Option<Pubkey>,
    /// The USDC mint. Fixed at initialisation.
    pub usdc_mint: Pubkey,
    /// Wallet that receives fees. USDC fees go to a token account it owns.
    pub treasury: Pubkey,
    /// Fee rate in basis points charged on spend transfers and vault withdrawals.
    pub fee_bps: u16,
    /// Largest SOL fee per transfer, in lamports. Zero means no cap.
    pub fee_cap_sol: u64,
    /// Largest USDC fee per transfer, in base units. Zero means no cap.
    pub fee_cap_usdc: u64,
    /// Largest SOL balance a deposit may bring a vault to, in lamports. Zero means no cap.
    pub vault_cap_sol: u64,
    /// Largest USDC balance a deposit may bring a vault to, in base units. Zero means no cap.
    pub vault_cap_usdc: u64,
    /// Blocks `deposit` while set.
    pub deposits_paused: bool,
    /// Blocks `spend_transfer` and `refill` while set.
    pub spend_paused: bool,
    pub bump: u8,
}

impl Config {
    /// Fee cap for `asset`, where zero means no cap.
    pub fn fee_cap(&self, asset: Asset) -> u64 {
        match asset {
            Asset::Sol => self.fee_cap_sol,
            Asset::Usdc => self.fee_cap_usdc,
        }
    }

    /// Vault balance cap for `asset`, where zero means no cap.
    pub fn vault_cap(&self, asset: Asset) -> u64 {
        match asset {
            Asset::Sol => self.vault_cap_sol,
            Asset::Usdc => self.vault_cap_usdc,
        }
    }
}

/// Long term balance protected by Winternitz one time signatures.
/// Seeds: `["vault", vault_id]`. SOL is held as lamports above the rent exempt
/// minimum of this account; USDC is held in this account's associated token
/// account.
#[account]
#[derive(InitSpace)]
pub struct Vault {
    /// Client chosen id the vault address is derived from. Clients derive it
    /// from the owner's seed so a restored wallet can find the vault again.
    pub vault_id: [u8; 32],
    /// `SHA256("QSPK" || pk_0 || ... || pk_66)` of the one time key for the
    /// current nonce.
    pub commitment: [u8; 32],
    /// Signature scheme protecting the vault. 1 is WOTS-SHA256-N24-W16.
    pub scheme_id: u8,
    /// Number of vault operations executed so far. Every operation signs over it.
    pub nonce: u64,
    pub kind: AccountKind,
    /// Handle claimed by the vault, without the `.quantsafe` suffix.
    #[max_len(32)]
    pub handle: Option<String>,
    /// Key that may freeze this vault's spend accounts and do nothing else.
    pub guardian: Option<Pubkey>,
    /// Index the next spend account will get. Never reused.
    pub spend_count: u32,
    /// Spend accounts currently open.
    pub open_spends: u32,
    pub created_at: i64,
    pub last_op_at: i64,
    pub bump: u8,
}

/// Day to day account linked to one vault and controlled by an Ed25519
/// session key. Seeds: `["spend", vault, index as u32 little endian]`.
/// SOL is held as lamports above the rent exempt minimum; USDC is held in this
/// account's associated token account.
#[account]
#[derive(InitSpace)]
pub struct SpendAccount {
    pub vault: Pubkey,
    pub index: u32,
    /// Ed25519 key allowed to send from this account within its policy.
    pub session_key: Pubkey,
    /// Unix time at which the session key stops working. Zero means no expiry.
    pub session_expires_at: i64,
    #[max_len(32)]
    pub label: String,
    /// Handle claimed by this spend account, without the `.quantsafe` suffix.
    #[max_len(32)]
    pub handle: Option<String>,
    /// Set by the guardian or the session key; cleared only by a vault operation.
    pub frozen: bool,
    pub created_at: i64,
    pub bump: u8,
}

/// Limits for one asset of a spend account.
#[derive(
    AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, Debug, Default, InitSpace,
)]
pub struct AssetLimits {
    /// Largest single transfer. Zero disables the asset.
    pub per_tx: u64,
    /// Most that may be sent per day window. Zero means no daily limit.
    pub daily: u64,
    /// Most that may be sent per week window. Zero means no weekly limit.
    pub weekly: u64,
}

/// Automatic top up of a spend account from its vault for one asset.
#[derive(
    AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, Debug, Default, InitSpace,
)]
pub struct RefillRule {
    /// Balance a refill tops the spend account up to. Zero turns refills off.
    pub target_balance: u64,
    /// Most a single refill may move. Zero means no per refill cap.
    pub max_per_refill: u64,
    /// Most refills may move per day window. Zero means no daily cap.
    pub max_per_day: u64,
}

/// Spending rules of one spend account. Seeds: `["policy", spend]`.
#[account]
#[derive(InitSpace)]
pub struct Policy {
    pub sol: AssetLimits,
    pub usdc: AssetLimits,
    /// Recipient wallets allowed to receive transfers. Empty allows any recipient.
    #[max_len(8)]
    pub allowlist: Vec<Pubkey>,
    pub refill_sol: RefillRule,
    pub refill_usdc: RefillRule,
    /// Start of the current day window for spend limits.
    pub day_start: i64,
    /// Start of the current week window for spend limits.
    pub week_start: i64,
    /// Amount sent in the current day window, indexed by asset (SOL, USDC).
    pub day_spent: [u64; 2],
    /// Amount sent in the current week window, indexed by asset (SOL, USDC).
    pub week_spent: [u64; 2],
    /// Start of the current day window for refills.
    pub refill_day_start: i64,
    /// Amount refilled in the current refill day window, indexed by asset.
    pub refilled_today: [u64; 2],
    pub bump: u8,
}

/// Ownership record for a `.quantsafe` handle. Seeds: `["handle", handle]`.
#[account]
#[derive(InitSpace)]
pub struct HandleClaim {
    #[max_len(32)]
    pub handle: String,
    /// Vault or spend account the handle resolves to.
    pub target: Pubkey,
    /// Vault that owns the target.
    pub vault: Pubkey,
    pub bump: u8,
}

/// Buffer holding a vault operation while its signature is uploaded.
/// Seeds: `["op", vault, stager]`. Zero copy, because the 1608 byte signature
/// is too large to deserialize onto the program stack. The layout is C with
/// explicit padding, so it has no implicit padding bytes and every bit pattern
/// is valid.
#[account(zero_copy(unsafe))]
#[repr(C)]
pub struct PendingOp {
    pub vault: Pubkey,
    /// Account that staged the operation and receives the rent back.
    pub stager: Pubkey,
    /// Vault nonce at staging time. Execution requires it to still be current.
    pub nonce: u64,
    pub created_at: i64,
    /// Number of meaningful bytes at the start of `payload`.
    pub payload_len: u16,
    /// Bitmask of written signature chunks: bit 0 is bytes 0..804, bit 1 is
    /// bytes 804..1608.
    pub sig_chunks: u8,
    pub bump: u8,
    /// Keeps the layout free of padding. Always zero.
    pub reserved: [u8; 4],
    /// Borsh encoded `OpEnvelope`, padded with zeros to 640 bytes.
    pub payload: [u8; 640],
    /// WOTS signature, 67 chain values of 24 bytes.
    pub signature: [u8; 1608],
}

impl PendingOp {
    /// Account data size, including the 8 byte discriminator.
    pub const SPACE: usize = 8 + core::mem::size_of::<PendingOp>();
}

// ---------------------------------------------------------------------------
// Address helpers
// ---------------------------------------------------------------------------

/// True when `key` is the vault PDA for `vault_id` and `bump`.
pub fn is_vault_address(key: &Pubkey, vault_id: &[u8; 32], bump: u8) -> bool {
    Pubkey::create_program_address(&[VAULT_SEED, vault_id.as_ref(), &[bump]], &crate::ID)
        .map(|k| k == *key)
        .unwrap_or(false)
}

/// True when `key` is the spend account PDA for (`vault`, `index`, `bump`).
pub fn is_spend_address(key: &Pubkey, vault: &Pubkey, index: u32, bump: u8) -> bool {
    Pubkey::create_program_address(
        &[SPEND_SEED, vault.as_ref(), &index.to_le_bytes(), &[bump]],
        &crate::ID,
    )
    .map(|k| k == *key)
    .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Handles
// ---------------------------------------------------------------------------

/// Checks a handle: 3 to 32 characters from `a-z`, `0-9`, `-` and `_`,
/// starting and ending with a letter or digit. Handles are stored without the
/// `.quantsafe` suffix.
pub fn validate_handle(handle: &str) -> Result<()> {
    let bytes = handle.as_bytes();
    require!(
        (MIN_HANDLE_LEN..=MAX_HANDLE_LEN).contains(&bytes.len()),
        QuantSafeError::InvalidHandle
    );
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    require!(
        bytes.iter().all(|&b| alnum(b) || b == b'-' || b == b'_'),
        QuantSafeError::InvalidHandle
    );
    let sep = |b: u8| b == b'-' || b == b'_';
    require!(
        !bytes.windows(2).any(|w| sep(w[0]) && sep(w[1])),
        QuantSafeError::InvalidHandle
    );
    require!(
        alnum(bytes[0]) && alnum(bytes[bytes.len() - 1]),
        QuantSafeError::InvalidHandle
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_rules() {
        for ok in [
            "abc",
            "alice",
            "research-agent",
            "a_b",
            "x9z",
            "0ab",
            &"a".repeat(32),
        ] {
            assert!(validate_handle(ok).is_ok(), "{ok} should be valid");
        }
        for bad in [
            "",
            "ab",
            &"a".repeat(33),
            "Alice",
            "-abc",
            "abc-",
            "_abc",
            "abc_",
            "a--b",
            "a__b",
            "a-_b",
            "a_-b",
            "a.b",
            "alice.quantsafe",
            "a b",
            "caf\u{e9}",
        ] {
            assert!(validate_handle(bad).is_err(), "{bad} should be invalid");
        }
    }

    #[test]
    fn pending_op_layout_has_no_padding() {
        // `PendingOp` implements `Pod` without the derive's padding check, so
        // this test is what guarantees the layout has no implicit padding.
        assert_eq!(core::mem::align_of::<PendingOp>(), 8);
        assert_eq!(
            core::mem::size_of::<PendingOp>(),
            32 + 32 + 8 + 8 + 2 + 1 + 1 + 4 + 640 + 1608
        );
        assert_eq!(PendingOp::SPACE, 2344);
    }

    #[test]
    fn asset_indexes() {
        assert_eq!(Asset::Sol.index(), 0);
        assert_eq!(Asset::Usdc.index(), 1);
    }
}
