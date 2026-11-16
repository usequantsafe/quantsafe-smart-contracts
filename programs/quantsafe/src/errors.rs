use anchor_lang::prelude::*;

/// Every error code the `quantsafe` program can fail with. Anchor assigns codes
/// in declaration order starting at 6000. Append new variants at the bottom and
/// never reorder the list, because clients map codes to names.
#[error_code]
pub enum QuantSafeError {
    #[msg("Config values are invalid")]
    InvalidConfig,
    #[msg("The fee rate may not exceed 100 basis points")]
    InvalidFee,
    #[msg("Only the admin may do this")]
    NotAdmin,
    #[msg("Only the proposed admin may accept the admin role")]
    NotPendingAdmin,
    #[msg("Deposits are paused")]
    DepositsPaused,
    #[msg("Spend account activity is paused")]
    SpendPaused,
    #[msg("This deposit would take the vault over its balance cap")]
    VaultCapExceeded,
    #[msg("The amount must be greater than zero")]
    ZeroAmount,
    #[msg("Not enough funds for this amount and its fee")]
    InsufficientFunds,
    #[msg("Handles are 3 to 32 characters of a to z, 0 to 9, hyphen or underscore, and start and end with a letter or digit")]
    InvalidHandle,
    #[msg("The handle account does not match the handle in this operation")]
    HandleMismatch,
    #[msg("The vault uses a signature scheme this program does not support")]
    UnsupportedScheme,
    #[msg("The vault signature does not verify against the vault commitment")]
    InvalidVaultSignature,
    #[msg("Both signature chunks must be written before execution")]
    SignatureIncomplete,
    #[msg("Signature chunk index or length is invalid")]
    InvalidSignatureChunk,
    #[msg("The staged operation was signed for an earlier vault nonce")]
    StaleOperation,
    #[msg("The staged payload is not a valid operation")]
    MalformedOperation,
    #[msg("The staged operation is a different kind than this instruction executes")]
    OperationMismatch,
    #[msg("The payload must be between 1 and 640 bytes")]
    PayloadTooLarge,
    #[msg("The destination does not match the signed destination")]
    InvalidDestination,
    #[msg("The treasury account does not belong to the configured treasury")]
    InvalidTreasury,
    #[msg("The mint is not the configured USDC mint, or the token program does not own it")]
    InvalidMint,
    #[msg("The signer is not the session key of this spend account")]
    InvalidSessionKey,
    #[msg("The session key of this spend account has expired")]
    SessionExpired,
    #[msg("This spend account is frozen")]
    SpendFrozen,
    #[msg("This spend account is not frozen")]
    NotFrozen,
    #[msg("This spend account is already frozen")]
    AlreadyFrozen,
    #[msg("Only the vault guardian or the session key may freeze this spend account")]
    NotAllowedToFreeze,
    #[msg("This asset is disabled for this spend account")]
    AssetNotAllowed,
    #[msg("The amount exceeds the per transaction limit")]
    PerTransactionLimit,
    #[msg("The amount exceeds the daily limit")]
    DailyLimit,
    #[msg("The amount exceeds the weekly limit")]
    WeeklyLimit,
    #[msg("The recipient is not on the allowlist")]
    RecipientNotAllowed,
    #[msg("Refills are off for this asset")]
    RefillDisabled,
    #[msg("Nothing to refill right now")]
    NothingToRefill,
    #[msg("The policy parameters are invalid")]
    InvalidPolicy,
    #[msg("A vault may have at most 16 open spend accounts")]
    TooManySpendAccounts,
    #[msg("The spend account does not match the index in this operation")]
    SpendIndexMismatch,
    #[msg("Arithmetic overflow")]
    MathOverflow,
    #[msg("The commitment must be nonzero and differ from the current one")]
    InvalidCommitment,
    #[msg("The guardian may not be the default public key")]
    InvalidGuardian,
    #[msg("This handle is already claimed")]
    HandleTaken,
    #[msg("USDC operations need the mint, token accounts and token program")]
    MissingTokenAccounts,
    #[msg("The token account is not the expected associated token account")]
    InvalidTokenAccount,
    #[msg("The account address is not the expected program address")]
    InvalidAccountAddress,
    #[msg("Only the account that staged this operation may change or cancel it")]
    NotStager,
    #[msg("There is no pending admin proposal to cancel")]
    NoPendingAdmin,
}
