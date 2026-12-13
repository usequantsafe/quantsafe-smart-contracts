//! QuantSafe on-chain program: self-custodial Solana accounts for people and
//! the AI agents that act for them.
//!
//! Every account has two parts. A vault holds the long term balance and is
//! controlled only by Winternitz one time signatures (WOTS), which are hash
//! based and do not rely on Ed25519. Spend accounts hold small day to day
//! balances, are controlled by Ed25519 session keys, and are bounded by an
//! on-chain policy (per transaction, daily and weekly limits, allowlist,
//! session expiry) that only a vault signature can change. A permissionless
//! refill moves funds from the vault to a spend account within signed limits.
//!
//! Vault operations are two phase. The operation payload is staged in a
//! `PendingOp` buffer, the 1608 byte signature is written in two chunks, and an
//! `execute_*` instruction verifies the signature, applies the operation and
//! rotates the vault to the next one time key. Anyone may submit any of these
//! transactions; the signature is the only authority.

use anchor_lang::prelude::*;
use anchor_lang::system_program::{self, Allocate, Assign, CreateAccount, Transfer};
use anchor_lang::AccountsClose;
use anchor_spl::associated_token::AssociatedToken;
use anchor_spl::token_interface::{
    self, CloseAccount, Mint, TokenAccount, TokenInterface, TransferChecked,
};

pub mod errors;
pub mod events;
pub mod fees;
pub mod ops;
pub mod policy;
pub mod schema;
pub mod wots;

use errors::QuantSafeError;
use events::*;
use ops::{OpEnvelope, OpKind, SkipReason, VaultOp};
use policy::{refill_amount, validate_label, validate_policy_params};
use schema::*;
use wots::{SCHEME_WOTS_V1, SIG_CHUNKS_COMPLETE, SIG_CHUNK_LEN};

declare_id!("2oXbCoD5JXXEV4wMmyPZ67Nd7632TseDfVfKGevKSzmL");

#[program]
pub mod quantsafe {
    use super::*;

    // -----------------------------------------------------------------------
    // Administration
    // -----------------------------------------------------------------------

    /// Creates the global config. The signer becomes admin. The USDC mint is
    /// fixed from here on. Fails with `InvalidFee` when `fee_bps` is above 100
    /// and with `InvalidConfig` when the mint or treasury is the default key.
    pub fn init_config(
        ctx: Context<InitConfig>,
        usdc_mint: Pubkey,
        treasury: Pubkey,
        fee_bps: u16,
        fee_cap_sol: u64,
        fee_cap_usdc: u64,
        vault_cap_sol: u64,
        vault_cap_usdc: u64,
    ) -> Result<()> {
        require!(
            usdc_mint != Pubkey::default() && treasury != Pubkey::default(),
            QuantSafeError::InvalidConfig
        );
        require!(fee_bps <= MAX_FEE_BPS, QuantSafeError::InvalidFee);
        let config = &mut ctx.accounts.config;
        config.admin = ctx.accounts.admin.key();
        config.pending_admin = None;
        config.usdc_mint = usdc_mint;
        config.treasury = treasury;
        config.fee_bps = fee_bps;
        config.fee_cap_sol = fee_cap_sol;
        config.fee_cap_usdc = fee_cap_usdc;
        config.vault_cap_sol = vault_cap_sol;
        config.vault_cap_usdc = vault_cap_usdc;
        config.deposits_paused = false;
        config.spend_paused = false;
        config.bump = ctx.bumps.config;
        emit!(ConfigInitialized {
            admin: config.admin,
            usdc_mint,
            treasury,
            fee_bps,
            fee_cap_sol,
            fee_cap_usdc,
            vault_cap_sol,
            vault_cap_usdc,
            timestamp: now()?,
        });
        Ok(())
    }

    /// Changes the treasury, fee rate, fee caps and vault caps. Admin only.
    pub fn update_config(
        ctx: Context<AdminOnly>,
        treasury: Pubkey,
        fee_bps: u16,
        fee_cap_sol: u64,
        fee_cap_usdc: u64,
        vault_cap_sol: u64,
        vault_cap_usdc: u64,
    ) -> Result<()> {
        require!(treasury != Pubkey::default(), QuantSafeError::InvalidConfig);
        require!(fee_bps <= MAX_FEE_BPS, QuantSafeError::InvalidFee);
        let config = &mut ctx.accounts.config;
        config.treasury = treasury;
        config.fee_bps = fee_bps;
        config.fee_cap_sol = fee_cap_sol;
        config.fee_cap_usdc = fee_cap_usdc;
        config.vault_cap_sol = vault_cap_sol;
        config.vault_cap_usdc = vault_cap_usdc;
        emit!(ConfigUpdated {
            admin: config.admin,
            treasury,
            fee_bps,
            fee_cap_sol,
            fee_cap_usdc,
            vault_cap_sol,
            vault_cap_usdc,
            timestamp: now()?,
        });
        Ok(())
    }

    /// Sets the emergency pause flags. `deposits_paused` blocks `deposit`.
    /// `spend_paused` blocks `spend_transfer` and `refill`. Neither flag ever
    /// blocks vault operations, so withdrawals and spend account closes always
    /// work. Admin only.
    pub fn set_pause(
        ctx: Context<AdminOnly>,
        deposits_paused: bool,
        spend_paused: bool,
    ) -> Result<()> {
        let config = &mut ctx.accounts.config;
        config.deposits_paused = deposits_paused;
        config.spend_paused = spend_paused;
        emit!(PauseChanged {
            admin: config.admin,
            deposits_paused,
            spend_paused,
            timestamp: now()?,
        });
        Ok(())
    }

    /// Proposes a new admin, who must call `accept_admin` to take over.
    /// Admin only. A later proposal replaces an earlier one. Proposing the
    /// default key or the current admin fails with `InvalidConfig`.
    pub fn propose_admin(ctx: Context<AdminOnly>, new_admin: Pubkey) -> Result<()> {
        require!(
            new_admin != Pubkey::default(),
            QuantSafeError::InvalidConfig
        );
        let config = &mut ctx.accounts.config;
        require!(new_admin != config.admin, QuantSafeError::InvalidConfig);
        config.pending_admin = Some(new_admin);
        emit!(AdminProposed {
            admin: config.admin,
            proposed_admin: new_admin,
            timestamp: now()?,
        });
        Ok(())
    }

    /// Withdraws the pending admin proposal. Admin only. Fails with
    /// `NoPendingAdmin` when nothing is pending.
    pub fn cancel_admin_proposal(ctx: Context<AdminOnly>) -> Result<()> {
        let config = &mut ctx.accounts.config;
        let cancelled_admin = config
            .pending_admin
            .take()
            .ok_or(QuantSafeError::NoPendingAdmin)?;
        emit!(AdminProposalCancelled {
            admin: config.admin,
            cancelled_admin,
            timestamp: now()?,
        });
        Ok(())
    }

    /// Completes an admin handoff. The signer must be the proposed admin.
    pub fn accept_admin(ctx: Context<AcceptAdmin>) -> Result<()> {
        let config = &mut ctx.accounts.config;
        let signer = ctx.accounts.new_admin.key();
        require!(
            config.pending_admin == Some(signer),
            QuantSafeError::NotPendingAdmin
        );
        let previous_admin = config.admin;
        config.admin = signer;
        config.pending_admin = None;
        emit!(AdminAccepted {
            previous_admin,
            admin: signer,
            timestamp: now()?,
        });
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Vault lifecycle
    // -----------------------------------------------------------------------

    /// Creates a vault protected by `commitment`, the WOTS public key
    /// commitment for nonce 0, together with the vault's USDC associated token
    /// account. Any account may pay. When `handle` is set, the `handle_claim`
    /// account must be the handle PDA `["handle", handle]`; otherwise it must
    /// be omitted.
    pub fn create_vault(
        ctx: Context<CreateVault>,
        vault_id: [u8; 32],
        commitment: [u8; 32],
        kind: AccountKind,
        handle: Option<String>,
        guardian: Option<Pubkey>,
    ) -> Result<()> {
        require!(commitment != [0u8; 32], QuantSafeError::InvalidCommitment);
        require!(
            guardian != Some(Pubkey::default()),
            QuantSafeError::InvalidGuardian
        );
        let now = now()?;
        let vault_key = ctx.accounts.vault.key();
        match (&handle, &ctx.accounts.handle_claim) {
            (Some(h), Some(claim)) => claim_handle(
                &claim.to_account_info(),
                &ctx.accounts.payer.to_account_info(),
                &ctx.accounts.system_program.to_account_info(),
                h,
                vault_key,
                vault_key,
            )?,
            (None, None) => {}
            _ => return err!(QuantSafeError::HandleMismatch),
        }

        let vault = &mut ctx.accounts.vault;
        vault.vault_id = vault_id;
        vault.commitment = commitment;
        vault.scheme_id = SCHEME_WOTS_V1;
        vault.nonce = 0;
        vault.kind = kind;
        vault.handle = handle.clone();
        vault.guardian = guardian;
        vault.spend_count = 0;
        vault.open_spends = 0;
        vault.created_at = now;
        vault.last_op_at = now;
        vault.bump = ctx.bumps.vault;

        emit!(VaultCreated {
            vault: vault_key,
            vault_id,
            commitment,
            kind,
            handle,
            guardian,
            payer: ctx.accounts.payer.key(),
            timestamp: now,
        });
        Ok(())
    }

    /// Deposits SOL or USDC into a vault. Blocked while deposits are paused.
    /// After the transfer the vault balance of that asset (lamports above rent
    /// for SOL, the token amount for USDC) must not exceed the vault cap when
    /// a cap is set. USDC deposits need `usdc_mint`, `depositor_usdc`,
    /// `vault_usdc` and `token_program`; SOL deposits leave them out.
    pub fn deposit(mut ctx: Context<Deposit>, asset: Asset, amount: u64) -> Result<()> {
        let a = &mut ctx.accounts;
        require!(!a.config.deposits_paused, QuantSafeError::DepositsPaused);
        require!(amount > 0, QuantSafeError::ZeroAmount);
        let cap = a.config.vault_cap(asset);
        match asset {
            Asset::Sol => {
                system_program::transfer(
                    CpiContext::new(
                        a.system_program.to_account_info(),
                        Transfer {
                            from: a.depositor.to_account_info(),
                            to: a.vault.to_account_info(),
                        },
                    ),
                    amount,
                )?;
                if cap != 0 {
                    let balance = available_lamports(&a.vault.to_account_info())?;
                    require!(balance <= cap, QuantSafeError::VaultCapExceeded);
                }
            }
            Asset::Usdc => {
                let mint = some(&a.usdc_mint)?;
                let from = some(&a.depositor_usdc)?;
                let token_program = some(&a.token_program)?;
                transfer_usdc(
                    token_program,
                    mint,
                    from,
                    some(&a.vault_usdc)?,
                    &a.depositor.to_account_info(),
                    &[],
                    amount,
                )?;
                if cap != 0 {
                    let vault_usdc = a
                        .vault_usdc
                        .as_mut()
                        .ok_or(QuantSafeError::MissingTokenAccounts)?;
                    vault_usdc.reload()?;
                    require!(vault_usdc.amount <= cap, QuantSafeError::VaultCapExceeded);
                }
            }
        }
        emit!(Deposited {
            vault: a.vault.key(),
            depositor: a.depositor.key(),
            asset,
            amount,
            timestamp: now()?,
        });
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Staging vault operations
    // -----------------------------------------------------------------------

    /// Stages a vault operation for the current vault nonce. `payload` is the
    /// Borsh encoding of an `OpEnvelope`, 1 to 640 bytes. The payload is
    /// decoded and checked here, before any signature is published, so a
    /// malformed or invalid operation is rejected while the one time key is
    /// still unused. One staged operation per (vault, stager) at a time.
    pub fn stage_op(ctx: Context<StageOp>, payload: Vec<u8>) -> Result<()> {
        require!(
            !payload.is_empty() && payload.len() <= MAX_PAYLOAD_LEN,
            QuantSafeError::PayloadTooLarge
        );
        let vault = &ctx.accounts.vault;
        let envelope = OpEnvelope::try_from_slice(&payload)
            .map_err(|_| error!(QuantSafeError::MalformedOperation))?;
        validate_envelope(&envelope, vault)?;
        let now = now()?;

        let mut pending = ctx.accounts.pending.load_init()?;
        pending.vault = vault.key();
        pending.stager = ctx.accounts.stager.key();
        pending.nonce = vault.nonce;
        pending.created_at = now;
        pending.payload_len = payload.len() as u16;
        pending.sig_chunks = 0;
        pending.bump = ctx.bumps.pending;
        pending.payload[..payload.len()].copy_from_slice(&payload);

        emit!(OpStaged {
            vault: vault.key(),
            stager: pending.stager,
            nonce: vault.nonce,
            kind: envelope.op.kind(),
            envelope,
            timestamp: now,
        });
        Ok(())
    }

    /// Writes one half of the WOTS signature into a staged operation. `chunk`
    /// 0 holds signature bytes 0..804 and `chunk` 1 holds bytes 804..1608.
    /// A chunk may be written again until the operation executes.
    pub fn write_signature(ctx: Context<WriteSignature>, chunk: u8, data: Vec<u8>) -> Result<()> {
        require!(
            chunk < 2 && data.len() == SIG_CHUNK_LEN,
            QuantSafeError::InvalidSignatureChunk
        );
        let mut pending = ctx.accounts.pending.load_mut()?;
        let start = usize::from(chunk) * SIG_CHUNK_LEN;
        pending.signature[start..start + SIG_CHUNK_LEN].copy_from_slice(&data);
        pending.sig_chunks |= 1 << chunk;
        emit!(SignatureWritten {
            vault: pending.vault,
            stager: pending.stager,
            nonce: pending.nonce,
            chunk,
            chunks_complete: pending.sig_chunks == SIG_CHUNKS_COMPLETE,
            timestamp: now()?,
        });
        Ok(())
    }

    /// Closes a staged operation and returns its rent to the stager.
    pub fn cancel_op(ctx: Context<CancelOp>) -> Result<()> {
        let pending = ctx.accounts.pending.load()?;
        let len = usize::from(pending.payload_len);
        let envelope = OpEnvelope::try_from_slice(&pending.payload[..len])
            .map_err(|_| error!(QuantSafeError::MalformedOperation))?;
        emit!(OpCancelled {
            vault: pending.vault,
            stager: pending.stager,
            nonce: pending.nonce,
            kind: envelope.op.kind(),
            timestamp: now()?,
        });
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Executing vault operations
    // -----------------------------------------------------------------------

    /// Executes a signed `Withdraw`: sends the amount from the vault to the
    /// signed destination and the fee on top to the treasury. For SOL,
    /// `destination` receives the lamports and the vault keeps its rent exempt
    /// minimum. For USDC, `destination_usdc` must be a USDC token account owned
    /// by the signed destination, and `treasury_usdc` is needed when the fee is
    /// nonzero. Never blocked by the pause flags. When the vault balance no
    /// longer covers the amount and fee, the operation is consumed without
    /// moving funds and `VaultOpSkipped` is emitted.
    pub fn execute_withdraw(ctx: Context<ExecuteWithdraw>) -> Result<()> {
        let now = now()?;
        let envelope = verify_op(&ctx.accounts.vault, &ctx.accounts.pending, OpKind::Withdraw)?;
        let next = envelope.next_commitment;
        let VaultOp::Withdraw {
            asset,
            amount,
            destination,
        } = envelope.op
        else {
            return err!(QuantSafeError::OperationMismatch);
        };
        let a = &ctx.accounts;
        require_keys_eq!(
            a.destination.key(),
            destination,
            QuantSafeError::InvalidDestination
        );
        let (fee, total) = a.config.quote(asset, amount)?;
        // Account checks first, so a wrong or missing account is an error the
        // submitter can fix by resubmitting, never a skip.
        let available = match asset {
            Asset::Sol => available_lamports(&a.vault.to_account_info())?,
            Asset::Usdc => {
                some(&a.usdc_mint)?;
                some(&a.token_program)?;
                some(&a.destination_usdc)?;
                if fee > 0 {
                    some(&a.treasury_usdc)?;
                }
                some(&a.vault_usdc)?.amount
            }
        };
        if available < total {
            return finish_op(
                &mut ctx.accounts.vault,
                next,
                OpKind::Withdraw,
                now,
                Some(SkipReason::InsufficientFunds),
            );
        }
        finish_op(&mut ctx.accounts.vault, next, OpKind::Withdraw, now, None)?;

        let a = &ctx.accounts;
        let vault_info = a.vault.to_account_info();
        match asset {
            Asset::Sol => {
                move_lamports(&vault_info, &a.destination.to_account_info(), amount)?;
                move_lamports(&vault_info, &a.treasury.to_account_info(), fee)?;
            }
            Asset::Usdc => {
                let mint = some(&a.usdc_mint)?;
                let token_program = some(&a.token_program)?;
                let vault_usdc = some(&a.vault_usdc)?;
                let destination_usdc = some(&a.destination_usdc)?;
                let vault_id = a.vault.vault_id;
                let bump = [a.vault.bump];
                let seeds: &[&[u8]] = &[VAULT_SEED, vault_id.as_ref(), &bump];
                transfer_usdc(
                    token_program,
                    mint,
                    vault_usdc,
                    destination_usdc,
                    &vault_info,
                    &[seeds],
                    amount,
                )?;
                if fee > 0 {
                    transfer_usdc(
                        token_program,
                        mint,
                        vault_usdc,
                        some(&a.treasury_usdc)?,
                        &vault_info,
                        &[seeds],
                        fee,
                    )?;
                }
            }
        }

        if fee > 0 {
            emit!(FeeCharged {
                payer: a.vault.key(),
                asset,
                amount: fee,
                treasury: a.config.treasury,
                timestamp: now,
            });
        }
        emit!(Withdrawn {
            vault: a.vault.key(),
            asset,
            amount,
            fee,
            destination,
            timestamp: now,
        });
        Ok(())
    }

    /// Executes a signed `OpenSpend`: creates spend account number
    /// `vault.spend_count` with its policy and USDC associated token account,
    /// and claims its handle when one is signed (pass the handle PDA as
    /// `handle_claim`, or omit it when there is no handle). A vault may have at
    /// most 16 open spend accounts. When the signed handle has been claimed
    /// by someone else since staging, the operation is consumed without
    /// opening anything: the accounts created for it are closed again with
    /// their rent returned to `payer`, and `VaultOpSkipped` is emitted.
    pub fn execute_open_spend(ctx: Context<ExecuteOpenSpend>) -> Result<()> {
        let now = now()?;
        let envelope = verify_op(&ctx.accounts.vault, &ctx.accounts.pending, OpKind::OpenSpend)?;
        let next = envelope.next_commitment;
        let VaultOp::OpenSpend {
            session_key,
            label,
            handle,
            policy,
        } = envelope.op
        else {
            return err!(QuantSafeError::OperationMismatch);
        };
        let vault_key = ctx.accounts.vault.key();
        let spend_key = ctx.accounts.spend.key();
        let index = ctx.accounts.vault.spend_count;

        let handle_free = match (&handle, &ctx.accounts.handle_claim) {
            (Some(h), Some(claim)) => handle_is_free(&claim.to_account_info(), h)?,
            (None, None) => true,
            _ => return err!(QuantSafeError::HandleMismatch),
        };
        if !handle_free {
            let a = &ctx.accounts;
            let index_bytes = index.to_le_bytes();
            let bump = [ctx.bumps.spend];
            let seeds: &[&[u8]] = &[SPEND_SEED, vault_key.as_ref(), &index_bytes, &bump];
            // An associated token account that already held tokens before this
            // instruction stays open; the next spend account at this index
            // reuses it.
            if a.spend_usdc.amount == 0 {
                token_interface::close_account(CpiContext::new_with_signer(
                    a.token_program.to_account_info(),
                    CloseAccount {
                        account: a.spend_usdc.to_account_info(),
                        destination: a.payer.to_account_info(),
                        authority: a.spend.to_account_info(),
                    },
                    &[seeds],
                ))?;
            }
            a.policy.close(a.payer.to_account_info())?;
            a.spend.close(a.payer.to_account_info())?;
            return finish_op(
                &mut ctx.accounts.vault,
                next,
                OpKind::OpenSpend,
                now,
                Some(SkipReason::HandleTaken),
            );
        }
        finish_op(&mut ctx.accounts.vault, next, OpKind::OpenSpend, now, None)?;

        match (&handle, &ctx.accounts.handle_claim) {
            (Some(h), Some(claim)) => claim_handle(
                &claim.to_account_info(),
                &ctx.accounts.payer.to_account_info(),
                &ctx.accounts.system_program.to_account_info(),
                h,
                spend_key,
                vault_key,
            )?,
            (None, None) => {}
            _ => return err!(QuantSafeError::HandleMismatch),
        }

        let spend = &mut ctx.accounts.spend;
        spend.vault = vault_key;
        spend.index = index;
        spend.session_key = session_key;
        spend.session_expires_at = policy.session_expires_at;
        spend.label = label.clone();
        spend.handle = handle.clone();
        spend.frozen = false;
        spend.created_at = now;
        spend.bump = ctx.bumps.spend;

        let policy_account: &mut Policy = &mut ctx.accounts.policy;
        *policy_account = Policy::from_params(&policy, now, ctx.bumps.policy);

        let vault = &mut ctx.accounts.vault;
        vault.spend_count = vault
            .spend_count
            .checked_add(1)
            .ok_or(QuantSafeError::MathOverflow)?;
        vault.open_spends = vault
            .open_spends
            .checked_add(1)
            .ok_or(QuantSafeError::MathOverflow)?;

        if handle.is_some() {
            emit!(HandleChanged {
                target: spend_key,
                vault: vault_key,
                old_handle: None,
                new_handle: handle.clone(),
                timestamp: now,
            });
        }
        emit!(SpendOpened {
            vault: vault_key,
            spend: spend_key,
            index,
            session_key,
            session_expires_at: policy.session_expires_at,
            label,
            handle,
            timestamp: now,
        });
        Ok(())
    }

    /// Executes a signed `UpdatePolicy`: replaces the limits, allowlist, refill
    /// rules and session expiry of a spend account. Spend and refill window
    /// counters are kept.
    pub fn execute_update_policy(ctx: Context<ExecuteUpdatePolicy>) -> Result<()> {
        let now = now()?;
        let op = consume_op(
            &mut ctx.accounts.vault,
            &ctx.accounts.pending,
            OpKind::UpdatePolicy,
            now,
        )?;
        let VaultOp::UpdatePolicy {
            spend_index,
            policy,
        } = op
        else {
            return err!(QuantSafeError::OperationMismatch);
        };
        let spend = &mut ctx.accounts.spend;
        require!(
            spend.index == spend_index,
            QuantSafeError::SpendIndexMismatch
        );
        spend.session_expires_at = policy.session_expires_at;
        ctx.accounts.policy.apply_params(&policy);
        emit!(PolicyUpdated {
            vault: ctx.accounts.vault.key(),
            spend: spend.key(),
            index: spend_index,
            session_expires_at: policy.session_expires_at,
            timestamp: now,
        });
        Ok(())
    }

    /// Executes a signed `RotateSessionKey`: sets a new session key and expiry
    /// on a spend account.
    pub fn execute_rotate_session_key(ctx: Context<ExecuteSpendOp>) -> Result<()> {
        let now = now()?;
        let op = consume_op(
            &mut ctx.accounts.vault,
            &ctx.accounts.pending,
            OpKind::RotateSessionKey,
            now,
        )?;
        let VaultOp::RotateSessionKey {
            spend_index,
            session_key,
            session_expires_at,
        } = op
        else {
            return err!(QuantSafeError::OperationMismatch);
        };
        let spend = &mut ctx.accounts.spend;
        require!(
            spend.index == spend_index,
            QuantSafeError::SpendIndexMismatch
        );
        spend.session_key = session_key;
        spend.session_expires_at = session_expires_at;
        emit!(SessionKeyRotated {
            vault: ctx.accounts.vault.key(),
            spend: spend.key(),
            index: spend_index,
            session_key,
            session_expires_at,
            timestamp: now,
        });
        Ok(())
    }

    /// Executes a signed `UnfreezeSpend`: clears the frozen flag of a spend
    /// account. When it is not frozen, the operation is consumed without
    /// changing anything and `VaultOpSkipped` is emitted.
    pub fn execute_unfreeze_spend(ctx: Context<ExecuteSpendOp>) -> Result<()> {
        let now = now()?;
        let envelope = verify_op(
            &ctx.accounts.vault,
            &ctx.accounts.pending,
            OpKind::UnfreezeSpend,
        )?;
        let next = envelope.next_commitment;
        let VaultOp::UnfreezeSpend { spend_index } = envelope.op else {
            return err!(QuantSafeError::OperationMismatch);
        };
        require!(
            ctx.accounts.spend.index == spend_index,
            QuantSafeError::SpendIndexMismatch
        );
        let skip = (!ctx.accounts.spend.frozen).then_some(SkipReason::NotFrozen);
        finish_op(&mut ctx.accounts.vault, next, OpKind::UnfreezeSpend, now, skip)?;
        if skip.is_some() {
            return Ok(());
        }
        let spend = &mut ctx.accounts.spend;
        spend.frozen = false;
        emit!(SpendUnfrozen {
            vault: ctx.accounts.vault.key(),
            spend: spend.key(),
            timestamp: now,
        });
        Ok(())
    }

    /// Executes a signed `CloseSpend`: moves the spend account's USDC to the
    /// vault, closes its token account, policy and handle claim, and closes the
    /// spend account itself. All SOL and rent go back to the vault. Works while
    /// paused and while the spend account is frozen. Pass the spend account's
    /// handle PDA as `handle_claim` when it has a handle, otherwise omit it.
    pub fn execute_close_spend(ctx: Context<ExecuteCloseSpend>) -> Result<()> {
        let now = now()?;
        let op = consume_op(
            &mut ctx.accounts.vault,
            &ctx.accounts.pending,
            OpKind::CloseSpend,
            now,
        )?;
        let VaultOp::CloseSpend { spend_index } = op else {
            return err!(QuantSafeError::OperationMismatch);
        };
        let a = &ctx.accounts;
        let spend = &a.spend;
        require!(
            spend.index == spend_index,
            QuantSafeError::SpendIndexMismatch
        );
        let vault_key = a.vault.key();
        let vault_info = a.vault.to_account_info();
        let spend_info = spend.to_account_info();

        let index_bytes = spend.index.to_le_bytes();
        let bump = [spend.bump];
        let seeds: &[&[u8]] = &[SPEND_SEED, spend.vault.as_ref(), &index_bytes, &bump];

        let usdc_swept = a.spend_usdc.amount;
        transfer_usdc(
            &a.token_program,
            &a.usdc_mint,
            &a.spend_usdc,
            &a.vault_usdc,
            &spend_info,
            &[seeds],
            usdc_swept,
        )?;
        token_interface::close_account(CpiContext::new_with_signer(
            a.token_program.to_account_info(),
            CloseAccount {
                account: a.spend_usdc.to_account_info(),
                destination: vault_info.clone(),
                authority: spend_info.clone(),
            },
            &[seeds],
        ))?;

        match (&spend.handle, &a.handle_claim) {
            (Some(h), Some(claim)) => {
                release_handle(claim, h, &spend.key(), &vault_key, vault_info.clone())?;
                emit!(HandleChanged {
                    target: spend.key(),
                    vault: vault_key,
                    old_handle: Some(h.clone()),
                    new_handle: None,
                    timestamp: now,
                });
            }
            (None, None) => {}
            _ => return err!(QuantSafeError::HandleMismatch),
        }

        let sol_swept = available_lamports(&spend_info)?;
        let spend_key = spend.key();

        let vault = &mut ctx.accounts.vault;
        vault.open_spends = vault
            .open_spends
            .checked_sub(1)
            .ok_or(QuantSafeError::MathOverflow)?;

        emit!(SpendClosed {
            vault: vault_key,
            spend: spend_key,
            index: spend_index,
            sol_swept,
            usdc_swept,
            timestamp: now,
        });
        // The spend account and its policy are closed to the vault by their
        // `close = vault` constraints when the instruction exits.
        Ok(())
    }

    /// Executes a signed `SetHandle`. Releases the vault's current handle claim
    /// (pass it as `current_handle_claim`) and claims the new handle (pass its
    /// PDA as `new_handle_claim`). Omit an account when there is nothing to
    /// release or claim. Setting the handle the vault already has changes
    /// nothing and needs neither account. Released claim rent goes to the vault.
    /// When the new handle has been claimed by someone else since staging, the
    /// operation is consumed without changing the handle and
    /// `VaultOpSkipped` is emitted.
    pub fn execute_set_handle(ctx: Context<ExecuteSetHandle>) -> Result<()> {
        let now = now()?;
        let envelope = verify_op(&ctx.accounts.vault, &ctx.accounts.pending, OpKind::SetHandle)?;
        let next = envelope.next_commitment;
        let VaultOp::SetHandle { handle } = envelope.op else {
            return err!(QuantSafeError::OperationMismatch);
        };
        let a = &ctx.accounts;
        let vault_key = a.vault.key();
        let old = a.vault.handle.clone();

        // Check every account before deciding to skip, so wrong accounts stay
        // a fixable error.
        let mut handle_free = true;
        if old == handle {
            require!(
                a.current_handle_claim.is_none() && a.new_handle_claim.is_none(),
                QuantSafeError::HandleMismatch
            );
        } else {
            match (&old, &a.current_handle_claim) {
                (Some(h), Some(claim)) => check_handle_claim(claim, h, &vault_key, &vault_key)?,
                (None, None) => {}
                _ => return err!(QuantSafeError::HandleMismatch),
            }
            match (&handle, &a.new_handle_claim) {
                (Some(h), Some(claim)) => handle_free = handle_is_free(&claim.to_account_info(), h)?,
                (None, None) => {}
                _ => return err!(QuantSafeError::HandleMismatch),
            }
        }
        if !handle_free {
            return finish_op(
                &mut ctx.accounts.vault,
                next,
                OpKind::SetHandle,
                now,
                Some(SkipReason::HandleTaken),
            );
        }
        finish_op(&mut ctx.accounts.vault, next, OpKind::SetHandle, now, None)?;

        let a = &ctx.accounts;
        if old != handle {
            if let (Some(h), Some(claim)) = (&old, &a.current_handle_claim) {
                release_handle(claim, h, &vault_key, &vault_key, a.vault.to_account_info())?;
            }
            match (&handle, &a.new_handle_claim) {
                (Some(h), Some(claim)) => claim_handle(
                    &claim.to_account_info(),
                    &a.payer.to_account_info(),
                    &a.system_program.to_account_info(),
                    h,
                    vault_key,
                    vault_key,
                )?,
                (None, None) => {}
                _ => return err!(QuantSafeError::HandleMismatch),
            }
        }

        ctx.accounts.vault.handle = handle.clone();
        emit!(HandleChanged {
            target: vault_key,
            vault: vault_key,
            old_handle: old,
            new_handle: handle,
            timestamp: now,
        });
        Ok(())
    }

    /// Executes a signed `SetGuardian`: sets or removes the key that may freeze
    /// this vault's spend accounts.
    pub fn execute_set_guardian(ctx: Context<ExecuteVaultOnlyOp>) -> Result<()> {
        let now = now()?;
        let op = consume_op(
            &mut ctx.accounts.vault,
            &ctx.accounts.pending,
            OpKind::SetGuardian,
            now,
        )?;
        let VaultOp::SetGuardian { guardian } = op else {
            return err!(QuantSafeError::OperationMismatch);
        };
        let vault = &mut ctx.accounts.vault;
        let old_guardian = vault.guardian;
        vault.guardian = guardian;
        emit!(GuardianChanged {
            vault: vault.key(),
            old_guardian,
            new_guardian: guardian,
            timestamp: now,
        });
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Spend accounts
    // -----------------------------------------------------------------------

    /// Sends SOL or USDC from a spend account, signed by its session key and
    /// checked against its policy. The fee is charged on top and paid to the
    /// treasury. Checks run in this order: spend pause, frozen, session
    /// expiry, asset enabled, nonzero amount, per transaction limit, daily
    /// limit, weekly limit, allowlist, balance. For USDC, `recipient` is the
    /// wallet that owns `recipient_usdc`, and `treasury_usdc` is needed when
    /// the fee is nonzero. `reference` carries an x402 payment id or any other
    /// 32 byte reference (zeros when unused).
    pub fn spend_transfer(
        mut ctx: Context<SpendTransferAccounts>,
        asset: Asset,
        amount: u64,
        reference: [u8; 32],
    ) -> Result<()> {
        let now = now()?;
        let a = &mut ctx.accounts;
        require!(!a.config.spend_paused, QuantSafeError::SpendPaused);
        require!(!a.spend.frozen, QuantSafeError::SpendFrozen);
        check_session(&a.spend, now)?;
        let recipient = a.recipient.key();
        a.policy.authorize_spend(asset, amount, &recipient, now)?;

        let (fee, total) = a.config.quote(asset, amount)?;
        let spend_info = a.spend.to_account_info();

        match asset {
            Asset::Sol => {
                require_keys_neq!(recipient, a.spend.key(), QuantSafeError::InvalidDestination);
                require!(
                    available_lamports(&spend_info)? >= total,
                    QuantSafeError::InsufficientFunds
                );
                move_lamports(&spend_info, &a.recipient.to_account_info(), amount)?;
                move_lamports(&spend_info, &a.treasury.to_account_info(), fee)?;
            }
            Asset::Usdc => {
                let mint = some(&a.usdc_mint)?;
                let token_program = some(&a.token_program)?;
                let spend_usdc = some(&a.spend_usdc)?;
                let recipient_usdc = some(&a.recipient_usdc)?;
                require_keys_neq!(
                    recipient_usdc.key(),
                    spend_usdc.key(),
                    QuantSafeError::InvalidDestination
                );
                require!(
                    spend_usdc.amount >= total,
                    QuantSafeError::InsufficientFunds
                );
                let index_bytes = a.spend.index.to_le_bytes();
                let bump = [a.spend.bump];
                let seeds: &[&[u8]] = &[SPEND_SEED, a.spend.vault.as_ref(), &index_bytes, &bump];
                transfer_usdc(
                    token_program,
                    mint,
                    spend_usdc,
                    recipient_usdc,
                    &spend_info,
                    &[seeds],
                    amount,
                )?;
                if fee > 0 {
                    transfer_usdc(
                        token_program,
                        mint,
                        spend_usdc,
                        some(&a.treasury_usdc)?,
                        &spend_info,
                        &[seeds],
                        fee,
                    )?;
                }
            }
        }

        a.policy.record_spend(asset, amount)?;
        if fee > 0 {
            emit!(FeeCharged {
                payer: a.spend.key(),
                asset,
                amount: fee,
                treasury: a.config.treasury,
                timestamp: now,
            });
        }
        emit!(SpendTransfer {
            spend: a.spend.key(),
            vault: a.spend.vault,
            asset,
            amount,
            fee,
            recipient,
            reference,
            timestamp: now,
        });
        Ok(())
    }

    /// Permissionless crank that tops a spend account up from its vault under
    /// the signed refill rule:
    /// `min(target - balance, max_per_refill, max_per_day - refilled_today,
    /// vault balance)`, where zero caps are ignored. Blocked while spend
    /// activity is paused, while the spend account is frozen, and after its
    /// session has expired. Charges no fee. USDC refills need `usdc_mint`,
    /// `vault_usdc`, `spend_usdc` and `token_program`.
    pub fn refill(mut ctx: Context<Refill>, asset: Asset) -> Result<()> {
        let now = now()?;
        let a = &mut ctx.accounts;
        require!(!a.config.spend_paused, QuantSafeError::SpendPaused);
        require!(!a.spend.frozen, QuantSafeError::SpendFrozen);
        check_session(&a.spend, now)?;
        let rule = *a.policy.refill_rule(asset);
        require!(rule.target_balance != 0, QuantSafeError::RefillDisabled);
        a.policy.roll_refill_window(now);
        let refilled_today = a.policy.refilled_today[asset.index()];

        let vault_info = a.vault.to_account_info();
        let spend_info = a.spend.to_account_info();
        let amount = match asset {
            Asset::Sol => {
                let amount = refill_amount(
                    &rule,
                    available_lamports(&spend_info)?,
                    refilled_today,
                    available_lamports(&vault_info)?,
                );
                require!(amount > 0, QuantSafeError::NothingToRefill);
                move_lamports(&vault_info, &spend_info, amount)?;
                amount
            }
            Asset::Usdc => {
                let mint = some(&a.usdc_mint)?;
                let token_program = some(&a.token_program)?;
                let vault_usdc = some(&a.vault_usdc)?;
                let spend_usdc = some(&a.spend_usdc)?;
                let amount =
                    refill_amount(&rule, spend_usdc.amount, refilled_today, vault_usdc.amount);
                require!(amount > 0, QuantSafeError::NothingToRefill);
                let vault_id = a.vault.vault_id;
                let bump = [a.vault.bump];
                let seeds: &[&[u8]] = &[VAULT_SEED, vault_id.as_ref(), &bump];
                transfer_usdc(
                    token_program,
                    mint,
                    vault_usdc,
                    spend_usdc,
                    &vault_info,
                    &[seeds],
                    amount,
                )?;
                amount
            }
        };
        a.policy.record_refill(asset, amount)?;
        emit!(Refilled {
            vault: a.vault.key(),
            spend: a.spend.key(),
            asset,
            amount,
            timestamp: now,
        });
        Ok(())
    }

    /// Freezes a spend account. The signer must be the vault guardian or the
    /// spend account's session key. Works while paused. Only a signed
    /// `UnfreezeSpend` vault operation can undo it.
    pub fn freeze_spend(ctx: Context<FreezeSpend>) -> Result<()> {
        let by = ctx.accounts.authority.key();
        let spend = &mut ctx.accounts.spend;
        require!(
            ctx.accounts.vault.guardian == Some(by) || spend.session_key == by,
            QuantSafeError::NotAllowedToFreeze
        );
        require!(!spend.frozen, QuantSafeError::AlreadyFrozen);
        spend.frozen = true;
        emit!(SpendFrozen {
            vault: spend.vault,
            spend: spend.key(),
            by,
            timestamp: now()?,
        });
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Vault operation core
// ---------------------------------------------------------------------------

/// Checks of an operation that depend only on its content and on vault state
/// that changes solely through vault operations. Run at staging, so invalid
/// operations are rejected before a signature is published, and again at
/// execution.
fn validate_envelope(envelope: &OpEnvelope, vault: &Vault) -> Result<()> {
    require!(
        envelope.next_commitment != [0u8; 32] && envelope.next_commitment != vault.commitment,
        QuantSafeError::InvalidCommitment
    );
    let spend_exists = |index: u32| -> Result<()> {
        require!(
            index < vault.spend_count,
            QuantSafeError::SpendIndexMismatch
        );
        Ok(())
    };
    match &envelope.op {
        VaultOp::Withdraw {
            amount,
            destination,
            ..
        } => {
            require!(*amount > 0, QuantSafeError::ZeroAmount);
            require!(
                *destination != Pubkey::default(),
                QuantSafeError::InvalidDestination
            );
        }
        VaultOp::OpenSpend {
            session_key,
            label,
            handle,
            policy,
        } => {
            require!(
                vault.open_spends < MAX_OPEN_SPENDS,
                QuantSafeError::TooManySpendAccounts
            );
            require!(
                *session_key != Pubkey::default(),
                QuantSafeError::InvalidSessionKey
            );
            validate_label(label)?;
            if let Some(h) = handle {
                validate_handle(h)?;
            }
            validate_policy_params(policy)?;
        }
        VaultOp::UpdatePolicy {
            spend_index,
            policy,
        } => {
            spend_exists(*spend_index)?;
            validate_policy_params(policy)?;
        }
        VaultOp::RotateSessionKey {
            spend_index,
            session_key,
            session_expires_at,
        } => {
            spend_exists(*spend_index)?;
            require!(
                *session_key != Pubkey::default(),
                QuantSafeError::InvalidSessionKey
            );
            require!(*session_expires_at >= 0, QuantSafeError::InvalidPolicy);
        }
        VaultOp::UnfreezeSpend { spend_index } | VaultOp::CloseSpend { spend_index } => {
            spend_exists(*spend_index)?;
        }
        VaultOp::SetHandle { handle } => {
            if let Some(h) = handle {
                validate_handle(h)?;
            }
        }
        VaultOp::SetGuardian { guardian } => {
            require!(
                *guardian != Some(Pubkey::default()),
                QuantSafeError::InvalidGuardian
            );
        }
    }
    Ok(())
}

/// Verifies the staged operation for the vault's current nonce, checks it is
/// of kind `expected`, then rotates the vault to the next one time key and
/// increments the nonce. Returns the operation to apply. The staged account is
/// closed to the stager by the caller's `close = stager` constraint.
fn consume_op(
    vault: &mut Account<Vault>,
    pending: &AccountLoader<PendingOp>,
    expected: OpKind,
    now: i64,
) -> Result<VaultOp> {
    let envelope = verify_op(vault, pending, expected)?;
    finish_op(vault, envelope.next_commitment, expected, now, None)?;
    Ok(envelope.op)
}

/// Verifies the staged operation for the vault's current nonce and checks it
/// is of kind `expected`. Changes nothing; the caller then calls `finish_op`.
fn verify_op(
    vault: &Account<Vault>,
    pending: &AccountLoader<PendingOp>,
    expected: OpKind,
) -> Result<OpEnvelope> {
    let vault_key = vault.key();
    let envelope = {
        let staged = pending.load()?;
        require_keys_eq!(
            staged.vault,
            vault_key,
            QuantSafeError::InvalidAccountAddress
        );
        require!(
            staged.sig_chunks == SIG_CHUNKS_COMPLETE,
            QuantSafeError::SignatureIncomplete
        );
        require!(staged.nonce == vault.nonce, QuantSafeError::StaleOperation);
        require!(
            vault.scheme_id == SCHEME_WOTS_V1,
            QuantSafeError::UnsupportedScheme
        );
        let len = usize::from(staged.payload_len);
        require!(
            (1..=MAX_PAYLOAD_LEN).contains(&len),
            QuantSafeError::MalformedOperation
        );
        let payload = &staged.payload[..len];
        let digest = wots::op_digest(&crate::ID, &vault_key, staged.nonce, payload);
        let recovered =
            wots::recover_commitment(&vault_key, staged.nonce, &digest, &staged.signature)?;
        require!(
            recovered == vault.commitment,
            QuantSafeError::InvalidVaultSignature
        );
        OpEnvelope::try_from_slice(payload)
            .map_err(|_| error!(QuantSafeError::MalformedOperation))?
    };
    require!(
        envelope.op.kind() == expected,
        QuantSafeError::OperationMismatch
    );
    validate_envelope(&envelope, vault)?;
    Ok(envelope)
}

/// Consumes a verified operation: rotates the vault to the next one time key
/// and increments the nonce. Emits `VaultOpExecuted` when the operation is
/// applied, or `VaultOpSkipped` with the reason when it is consumed without
/// being applied. Either way the signature can never be used again.
fn finish_op(
    vault: &mut Account<Vault>,
    next_commitment: [u8; 32],
    kind: OpKind,
    now: i64,
    skipped: Option<SkipReason>,
) -> Result<()> {
    let consumed = vault.nonce;
    vault.commitment = next_commitment;
    vault.nonce = consumed
        .checked_add(1)
        .ok_or(QuantSafeError::MathOverflow)?;
    vault.last_op_at = now;
    match skipped {
        None => emit!(VaultOpExecuted {
            vault: vault.key(),
            nonce: consumed,
            kind,
            next_commitment,
            timestamp: now,
        }),
        Some(reason) => emit!(VaultOpSkipped {
            vault: vault.key(),
            nonce: consumed,
            kind,
            reason,
            next_commitment,
            timestamp: now,
        }),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn now() -> Result<i64> {
    Ok(Clock::get()?.unix_timestamp)
}

fn check_session(spend: &SpendAccount, now: i64) -> Result<()> {
    require!(
        spend.session_expires_at == 0 || now < spend.session_expires_at,
        QuantSafeError::SessionExpired
    );
    Ok(())
}

/// Unwraps an optional token account, mint or program needed for USDC.
fn some<T>(account: &Option<T>) -> Result<&T> {
    account
        .as_ref()
        .ok_or_else(|| error!(QuantSafeError::MissingTokenAccounts))
}

/// Lamports above the rent exempt minimum of the account's current size.
fn available_lamports(info: &AccountInfo) -> Result<u64> {
    let rent = Rent::get()?.minimum_balance(info.data_len());
    Ok(info.lamports().saturating_sub(rent))
}

/// Moves lamports out of an account this program owns. Callers check that the
/// source keeps its rent exempt minimum.
fn move_lamports(from: &AccountInfo, to: &AccountInfo, amount: u64) -> Result<()> {
    if amount == 0 || from.key == to.key {
        return Ok(());
    }
    let from_balance = from
        .lamports()
        .checked_sub(amount)
        .ok_or(QuantSafeError::InsufficientFunds)?;
    let to_balance = to
        .lamports()
        .checked_add(amount)
        .ok_or(QuantSafeError::MathOverflow)?;
    **from.try_borrow_mut_lamports()? = from_balance;
    **to.try_borrow_mut_lamports()? = to_balance;
    Ok(())
}

/// `transfer_checked` of USDC, signed by a PDA when `signer_seeds` is not empty.
fn transfer_usdc<'info>(
    token_program: &Interface<'info, TokenInterface>,
    mint: &InterfaceAccount<'info, Mint>,
    from: &InterfaceAccount<'info, TokenAccount>,
    to: &InterfaceAccount<'info, TokenAccount>,
    authority: &AccountInfo<'info>,
    signer_seeds: &[&[&[u8]]],
    amount: u64,
) -> Result<()> {
    if amount == 0 {
        return Ok(());
    }
    token_interface::transfer_checked(
        CpiContext::new_with_signer(
            token_program.to_account_info(),
            TransferChecked {
                from: from.to_account_info(),
                mint: mint.to_account_info(),
                to: to.to_account_info(),
                authority: authority.clone(),
            },
            signer_seeds,
        ),
        amount,
        mint.decimals,
    )
}

/// Creates a program owned PDA, also when someone has already sent lamports
/// to its address.
fn create_pda_account<'info>(
    payer: &AccountInfo<'info>,
    new_account: &AccountInfo<'info>,
    system: &AccountInfo<'info>,
    space: usize,
    signer_seeds: &[&[&[u8]]],
) -> Result<()> {
    let required = Rent::get()?.minimum_balance(space);
    let current = new_account.lamports();
    if current == 0 {
        return system_program::create_account(
            CpiContext::new_with_signer(
                system.clone(),
                CreateAccount {
                    from: payer.clone(),
                    to: new_account.clone(),
                },
                signer_seeds,
            ),
            required,
            space as u64,
            &crate::ID,
        );
    }
    let top_up = required.saturating_sub(current);
    if top_up > 0 {
        system_program::transfer(
            CpiContext::new(
                system.clone(),
                Transfer {
                    from: payer.clone(),
                    to: new_account.clone(),
                },
            ),
            top_up,
        )?;
    }
    system_program::allocate(
        CpiContext::new_with_signer(
            system.clone(),
            Allocate {
                account_to_allocate: new_account.clone(),
            },
            signer_seeds,
        ),
        space as u64,
    )?;
    system_program::assign(
        CpiContext::new_with_signer(
            system.clone(),
            Assign {
                account_to_assign: new_account.clone(),
            },
            signer_seeds,
        ),
        &crate::ID,
    )
}

/// Claims `handle` for `target` by creating its `HandleClaim` PDA. Fails with
/// `HandleMismatch` when `claim` is not the PDA for `handle` and with
/// `HandleTaken` when the handle is already claimed.
fn claim_handle<'info>(
    claim: &AccountInfo<'info>,
    payer: &AccountInfo<'info>,
    system: &AccountInfo<'info>,
    handle: &str,
    target: Pubkey,
    vault: Pubkey,
) -> Result<()> {
    require!(handle_is_free(claim, handle)?, QuantSafeError::HandleTaken);
    let (_, bump) = Pubkey::find_program_address(&[HANDLE_SEED, handle.as_bytes()], &crate::ID);
    let bump_bytes = [bump];
    let seeds: &[&[u8]] = &[HANDLE_SEED, handle.as_bytes(), &bump_bytes];
    create_pda_account(payer, claim, system, 8 + HandleClaim::INIT_SPACE, &[seeds])?;
    let record = HandleClaim {
        handle: handle.to_string(),
        target,
        vault,
        bump,
    };
    let mut data = claim.try_borrow_mut_data()?;
    let mut writer: &mut [u8] = &mut data;
    record.try_serialize(&mut writer)
}

/// Checks that `claim` is the handle PDA for `handle` and reports whether
/// the handle is still unclaimed (no program owned data at that address;
/// lamports sent there by someone do not count as a claim). Fails with
/// `InvalidHandle` for a malformed handle and `HandleMismatch` for a wrong
/// address.
fn handle_is_free(claim: &AccountInfo, handle: &str) -> Result<bool> {
    validate_handle(handle)?;
    let (expected, _) = Pubkey::find_program_address(&[HANDLE_SEED, handle.as_bytes()], &crate::ID);
    require_keys_eq!(claim.key(), expected, QuantSafeError::HandleMismatch);
    Ok(claim.owner == &system_program::ID && claim.data_is_empty())
}

/// Releases a handle claim held by `target` and sends its rent to `destination`.
fn release_handle<'info>(
    claim: &Account<'info, HandleClaim>,
    handle: &str,
    target: &Pubkey,
    vault: &Pubkey,
    destination: AccountInfo<'info>,
) -> Result<()> {
    check_handle_claim(claim, handle, target, vault)?;
    claim.close(destination)
}

/// Checks that `claim` is the claim of `handle` held by `target` of `vault`.
fn check_handle_claim(
    claim: &Account<HandleClaim>,
    handle: &str,
    target: &Pubkey,
    vault: &Pubkey,
) -> Result<()> {
    require!(
        claim.handle == handle && claim.target == *target && claim.vault == *vault,
        QuantSafeError::HandleMismatch
    );
    let expected = Pubkey::create_program_address(
        &[HANDLE_SEED, handle.as_bytes(), &[claim.bump]],
        &crate::ID,
    )
    .map_err(|_| error!(QuantSafeError::HandleMismatch))?;
    require_keys_eq!(claim.key(), expected, QuantSafeError::HandleMismatch);
    Ok(())
}

// ---------------------------------------------------------------------------
// Account contexts
// ---------------------------------------------------------------------------

#[derive(Accounts)]
pub struct InitConfig<'info> {
    /// Pays for the config and becomes the admin.
    #[account(mut)]
    pub admin: Signer<'info>,
    #[account(
        init,
        payer = admin,
        space = 8 + Config::INIT_SPACE,
        seeds = [CONFIG_SEED],
        bump
    )]
    pub config: Box<Account<'info, Config>>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct AdminOnly<'info> {
    pub admin: Signer<'info>,
    #[account(
        mut,
        seeds = [CONFIG_SEED],
        bump = config.bump,
        constraint = config.admin == admin.key() @ QuantSafeError::NotAdmin
    )]
    pub config: Box<Account<'info, Config>>,
}

#[derive(Accounts)]
pub struct AcceptAdmin<'info> {
    /// The proposed admin.
    pub new_admin: Signer<'info>,
    #[account(mut, seeds = [CONFIG_SEED], bump = config.bump)]
    pub config: Box<Account<'info, Config>>,
}

#[derive(Accounts)]
#[instruction(vault_id: [u8; 32])]
pub struct CreateVault<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(seeds = [CONFIG_SEED], bump = config.bump)]
    pub config: Box<Account<'info, Config>>,
    #[account(
        init,
        payer = payer,
        space = 8 + Vault::INIT_SPACE,
        seeds = [VAULT_SEED, vault_id.as_ref()],
        bump
    )]
    pub vault: Box<Account<'info, Vault>>,
    #[account(
        address = config.usdc_mint @ QuantSafeError::InvalidMint,
        mint::token_program = token_program
    )]
    pub usdc_mint: Box<InterfaceAccount<'info, Mint>>,
    /// The vault's USDC associated token account. Created when it does not exist yet.
    #[account(
        init_if_needed,
        payer = payer,
        associated_token::mint = usdc_mint,
        associated_token::authority = vault,
        associated_token::token_program = token_program
    )]
    pub vault_usdc: Box<InterfaceAccount<'info, TokenAccount>>,
    /// CHECK: Handle PDA `["handle", handle]`, required when a handle is given
    /// and omitted otherwise. The handler checks the address and that the
    /// handle is unclaimed, then creates it.
    #[account(mut)]
    pub handle_claim: Option<UncheckedAccount<'info>>,
    pub token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(mut)]
    pub depositor: Signer<'info>,
    #[account(seeds = [CONFIG_SEED], bump = config.bump)]
    pub config: Box<Account<'info, Config>>,
    #[account(
        mut,
        constraint = is_vault_address(&vault.key(), &vault.vault_id, vault.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub vault: Box<Account<'info, Vault>>,
    /// USDC only.
    #[account(
        address = config.usdc_mint @ QuantSafeError::InvalidMint,
        mint::token_program = token_program
    )]
    pub usdc_mint: Option<Box<InterfaceAccount<'info, Mint>>>,
    /// USDC only. Token account the depositor sends from.
    #[account(
        mut,
        constraint = depositor_usdc.mint == config.usdc_mint @ QuantSafeError::InvalidMint
    )]
    pub depositor_usdc: Option<Box<InterfaceAccount<'info, TokenAccount>>>,
    /// USDC only. The vault's USDC associated token account.
    #[account(
        mut,
        associated_token::mint = usdc_mint,
        associated_token::authority = vault,
        associated_token::token_program = token_program
    )]
    pub vault_usdc: Option<Box<InterfaceAccount<'info, TokenAccount>>>,
    /// USDC only.
    pub token_program: Option<Interface<'info, TokenInterface>>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct StageOp<'info> {
    /// Pays rent for the staged operation and gets it back on execute or cancel.
    #[account(mut)]
    pub stager: Signer<'info>,
    #[account(
        constraint = is_vault_address(&vault.key(), &vault.vault_id, vault.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub vault: Box<Account<'info, Vault>>,
    #[account(
        init,
        payer = stager,
        space = PendingOp::SPACE,
        seeds = [PENDING_OP_SEED, vault.key().as_ref(), stager.key().as_ref()],
        bump
    )]
    pub pending: AccountLoader<'info, PendingOp>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct WriteSignature<'info> {
    pub stager: Signer<'info>,
    #[account(
        mut,
        constraint = pending.load()?.stager == stager.key() @ QuantSafeError::NotStager
    )]
    pub pending: AccountLoader<'info, PendingOp>,
}

#[derive(Accounts)]
pub struct CancelOp<'info> {
    #[account(mut)]
    pub stager: Signer<'info>,
    #[account(
        mut,
        constraint = pending.load()?.stager == stager.key() @ QuantSafeError::NotStager,
        close = stager
    )]
    pub pending: AccountLoader<'info, PendingOp>,
}

#[derive(Accounts)]
pub struct ExecuteWithdraw<'info> {
    #[account(seeds = [CONFIG_SEED], bump = config.bump)]
    pub config: Box<Account<'info, Config>>,
    #[account(
        mut,
        constraint = is_vault_address(&vault.key(), &vault.vault_id, vault.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub vault: Box<Account<'info, Vault>>,
    #[account(
        mut,
        seeds = [PENDING_OP_SEED, vault.key().as_ref(), stager.key().as_ref()],
        bump = pending.load()?.bump,
        close = stager
    )]
    pub pending: AccountLoader<'info, PendingOp>,
    /// CHECK: Must be the stager recorded in `pending`; receives its rent.
    #[account(mut, address = pending.load()?.stager @ QuantSafeError::NotStager)]
    pub stager: UncheckedAccount<'info>,
    /// CHECK: Must equal the signed destination; checked in the handler.
    /// Receives the lamports of a SOL withdrawal.
    #[account(mut)]
    pub destination: UncheckedAccount<'info>,
    /// CHECK: Must be `config.treasury`; receives SOL fees.
    #[account(mut, address = config.treasury @ QuantSafeError::InvalidTreasury)]
    pub treasury: UncheckedAccount<'info>,
    /// USDC only.
    #[account(
        address = config.usdc_mint @ QuantSafeError::InvalidMint,
        mint::token_program = token_program
    )]
    pub usdc_mint: Option<Box<InterfaceAccount<'info, Mint>>>,
    /// USDC only. The vault's USDC associated token account.
    #[account(
        mut,
        associated_token::mint = usdc_mint,
        associated_token::authority = vault,
        associated_token::token_program = token_program
    )]
    pub vault_usdc: Option<Box<InterfaceAccount<'info, TokenAccount>>>,
    /// USDC only. A USDC token account owned by the signed destination.
    #[account(
        mut,
        constraint = destination_usdc.mint == config.usdc_mint @ QuantSafeError::InvalidDestination,
        constraint = destination_usdc.owner == destination.key() @ QuantSafeError::InvalidDestination
    )]
    pub destination_usdc: Option<Box<InterfaceAccount<'info, TokenAccount>>>,
    /// USDC only, when the fee is nonzero. A USDC token account owned by the treasury.
    #[account(
        mut,
        constraint = treasury_usdc.mint == config.usdc_mint @ QuantSafeError::InvalidTreasury,
        constraint = treasury_usdc.owner == config.treasury @ QuantSafeError::InvalidTreasury
    )]
    pub treasury_usdc: Option<Box<InterfaceAccount<'info, TokenAccount>>>,
    /// USDC only.
    pub token_program: Option<Interface<'info, TokenInterface>>,
}

#[derive(Accounts)]
pub struct ExecuteOpenSpend<'info> {
    /// Pays rent for the spend account, policy, token account and handle claim.
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(seeds = [CONFIG_SEED], bump = config.bump)]
    pub config: Box<Account<'info, Config>>,
    #[account(
        mut,
        constraint = is_vault_address(&vault.key(), &vault.vault_id, vault.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub vault: Box<Account<'info, Vault>>,
    #[account(
        mut,
        seeds = [PENDING_OP_SEED, vault.key().as_ref(), stager.key().as_ref()],
        bump = pending.load()?.bump,
        close = stager
    )]
    pub pending: AccountLoader<'info, PendingOp>,
    /// CHECK: Must be the stager recorded in `pending`; receives its rent.
    #[account(mut, address = pending.load()?.stager @ QuantSafeError::NotStager)]
    pub stager: UncheckedAccount<'info>,
    /// The new spend account, at index `vault.spend_count`.
    #[account(
        init,
        payer = payer,
        space = 8 + SpendAccount::INIT_SPACE,
        seeds = [SPEND_SEED, vault.key().as_ref(), &vault.spend_count.to_le_bytes()],
        bump
    )]
    pub spend: Box<Account<'info, SpendAccount>>,
    #[account(
        init,
        payer = payer,
        space = 8 + Policy::INIT_SPACE,
        seeds = [POLICY_SEED, spend.key().as_ref()],
        bump
    )]
    pub policy: Box<Account<'info, Policy>>,
    #[account(
        address = config.usdc_mint @ QuantSafeError::InvalidMint,
        mint::token_program = token_program
    )]
    pub usdc_mint: Box<InterfaceAccount<'info, Mint>>,
    /// The spend account's USDC associated token account. Created when it does not exist yet.
    #[account(
        init_if_needed,
        payer = payer,
        associated_token::mint = usdc_mint,
        associated_token::authority = spend,
        associated_token::token_program = token_program
    )]
    pub spend_usdc: Box<InterfaceAccount<'info, TokenAccount>>,
    /// CHECK: Handle PDA `["handle", handle]`, required when the operation
    /// names a handle and omitted otherwise. The handler checks the address
    /// and that the handle is unclaimed, then creates it.
    #[account(mut)]
    pub handle_claim: Option<UncheckedAccount<'info>>,
    pub token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ExecuteUpdatePolicy<'info> {
    #[account(
        mut,
        constraint = is_vault_address(&vault.key(), &vault.vault_id, vault.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub vault: Box<Account<'info, Vault>>,
    #[account(
        mut,
        seeds = [PENDING_OP_SEED, vault.key().as_ref(), stager.key().as_ref()],
        bump = pending.load()?.bump,
        close = stager
    )]
    pub pending: AccountLoader<'info, PendingOp>,
    /// CHECK: Must be the stager recorded in `pending`; receives its rent.
    #[account(mut, address = pending.load()?.stager @ QuantSafeError::NotStager)]
    pub stager: UncheckedAccount<'info>,
    #[account(
        mut,
        has_one = vault @ QuantSafeError::SpendIndexMismatch,
        constraint = is_spend_address(&spend.key(), &spend.vault, spend.index, spend.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub spend: Box<Account<'info, SpendAccount>>,
    #[account(mut, seeds = [POLICY_SEED, spend.key().as_ref()], bump = policy.bump)]
    pub policy: Box<Account<'info, Policy>>,
}

/// Accounts for vault operations that change one spend account:
/// `execute_rotate_session_key` and `execute_unfreeze_spend`.
#[derive(Accounts)]
pub struct ExecuteSpendOp<'info> {
    #[account(
        mut,
        constraint = is_vault_address(&vault.key(), &vault.vault_id, vault.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub vault: Box<Account<'info, Vault>>,
    #[account(
        mut,
        seeds = [PENDING_OP_SEED, vault.key().as_ref(), stager.key().as_ref()],
        bump = pending.load()?.bump,
        close = stager
    )]
    pub pending: AccountLoader<'info, PendingOp>,
    /// CHECK: Must be the stager recorded in `pending`; receives its rent.
    #[account(mut, address = pending.load()?.stager @ QuantSafeError::NotStager)]
    pub stager: UncheckedAccount<'info>,
    #[account(
        mut,
        has_one = vault @ QuantSafeError::SpendIndexMismatch,
        constraint = is_spend_address(&spend.key(), &spend.vault, spend.index, spend.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub spend: Box<Account<'info, SpendAccount>>,
}

#[derive(Accounts)]
pub struct ExecuteCloseSpend<'info> {
    #[account(seeds = [CONFIG_SEED], bump = config.bump)]
    pub config: Box<Account<'info, Config>>,
    #[account(
        mut,
        constraint = is_vault_address(&vault.key(), &vault.vault_id, vault.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub vault: Box<Account<'info, Vault>>,
    #[account(
        mut,
        seeds = [PENDING_OP_SEED, vault.key().as_ref(), stager.key().as_ref()],
        bump = pending.load()?.bump,
        close = stager
    )]
    pub pending: AccountLoader<'info, PendingOp>,
    /// CHECK: Must be the stager recorded in `pending`; receives its rent.
    #[account(mut, address = pending.load()?.stager @ QuantSafeError::NotStager)]
    pub stager: UncheckedAccount<'info>,
    /// Closed to the vault when the instruction completes.
    #[account(
        mut,
        has_one = vault @ QuantSafeError::SpendIndexMismatch,
        constraint = is_spend_address(&spend.key(), &spend.vault, spend.index, spend.bump)
            @ QuantSafeError::InvalidAccountAddress,
        close = vault
    )]
    pub spend: Box<Account<'info, SpendAccount>>,
    /// Closed to the vault when the instruction completes.
    #[account(
        mut,
        seeds = [POLICY_SEED, spend.key().as_ref()],
        bump = policy.bump,
        close = vault
    )]
    pub policy: Box<Account<'info, Policy>>,
    #[account(
        address = config.usdc_mint @ QuantSafeError::InvalidMint,
        mint::token_program = token_program
    )]
    pub usdc_mint: Box<InterfaceAccount<'info, Mint>>,
    #[account(
        mut,
        associated_token::mint = usdc_mint,
        associated_token::authority = vault,
        associated_token::token_program = token_program
    )]
    pub vault_usdc: Box<InterfaceAccount<'info, TokenAccount>>,
    /// Emptied into `vault_usdc` and closed to the vault.
    #[account(
        mut,
        associated_token::mint = usdc_mint,
        associated_token::authority = spend,
        associated_token::token_program = token_program
    )]
    pub spend_usdc: Box<InterfaceAccount<'info, TokenAccount>>,
    /// The spend account's handle claim, required when it has a handle and
    /// omitted otherwise. Closed to the vault.
    #[account(mut)]
    pub handle_claim: Option<Account<'info, HandleClaim>>,
    pub token_program: Interface<'info, TokenInterface>,
}

#[derive(Accounts)]
pub struct ExecuteSetHandle<'info> {
    /// Pays rent for a new handle claim.
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(
        mut,
        constraint = is_vault_address(&vault.key(), &vault.vault_id, vault.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub vault: Box<Account<'info, Vault>>,
    #[account(
        mut,
        seeds = [PENDING_OP_SEED, vault.key().as_ref(), stager.key().as_ref()],
        bump = pending.load()?.bump,
        close = stager
    )]
    pub pending: AccountLoader<'info, PendingOp>,
    /// CHECK: Must be the stager recorded in `pending`; receives its rent.
    #[account(mut, address = pending.load()?.stager @ QuantSafeError::NotStager)]
    pub stager: UncheckedAccount<'info>,
    /// The vault's current handle claim, required when the vault has a handle
    /// that changes and omitted otherwise. Closed to the vault.
    #[account(mut)]
    pub current_handle_claim: Option<Account<'info, HandleClaim>>,
    /// CHECK: Handle PDA `["handle", new handle]`, required when a new handle
    /// is set and omitted otherwise. The handler checks the address and that
    /// the handle is unclaimed, then creates it.
    #[account(mut)]
    pub new_handle_claim: Option<UncheckedAccount<'info>>,
    pub system_program: Program<'info, System>,
}

/// Accounts for vault operations that change only the vault: `execute_set_guardian`.
#[derive(Accounts)]
pub struct ExecuteVaultOnlyOp<'info> {
    #[account(
        mut,
        constraint = is_vault_address(&vault.key(), &vault.vault_id, vault.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub vault: Box<Account<'info, Vault>>,
    #[account(
        mut,
        seeds = [PENDING_OP_SEED, vault.key().as_ref(), stager.key().as_ref()],
        bump = pending.load()?.bump,
        close = stager
    )]
    pub pending: AccountLoader<'info, PendingOp>,
    /// CHECK: Must be the stager recorded in `pending`; receives its rent.
    #[account(mut, address = pending.load()?.stager @ QuantSafeError::NotStager)]
    pub stager: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct SpendTransferAccounts<'info> {
    /// The spend account's session key.
    pub session_key: Signer<'info>,
    #[account(seeds = [CONFIG_SEED], bump = config.bump)]
    pub config: Box<Account<'info, Config>>,
    #[account(
        mut,
        constraint = spend.session_key == session_key.key() @ QuantSafeError::InvalidSessionKey,
        constraint = is_spend_address(&spend.key(), &spend.vault, spend.index, spend.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub spend: Box<Account<'info, SpendAccount>>,
    #[account(mut, seeds = [POLICY_SEED, spend.key().as_ref()], bump = policy.bump)]
    pub policy: Box<Account<'info, Policy>>,
    /// CHECK: Recipient wallet, checked against the allowlist. Receives the
    /// lamports of a SOL transfer; for USDC it must own `recipient_usdc`.
    #[account(mut)]
    pub recipient: UncheckedAccount<'info>,
    /// CHECK: Must be `config.treasury`; receives SOL fees.
    #[account(mut, address = config.treasury @ QuantSafeError::InvalidTreasury)]
    pub treasury: UncheckedAccount<'info>,
    /// USDC only.
    #[account(
        address = config.usdc_mint @ QuantSafeError::InvalidMint,
        mint::token_program = token_program
    )]
    pub usdc_mint: Option<Box<InterfaceAccount<'info, Mint>>>,
    /// USDC only. The spend account's USDC associated token account.
    #[account(
        mut,
        associated_token::mint = usdc_mint,
        associated_token::authority = spend,
        associated_token::token_program = token_program
    )]
    pub spend_usdc: Option<Box<InterfaceAccount<'info, TokenAccount>>>,
    /// USDC only. A USDC token account owned by `recipient`.
    #[account(
        mut,
        constraint = recipient_usdc.mint == config.usdc_mint @ QuantSafeError::InvalidDestination,
        constraint = recipient_usdc.owner == recipient.key() @ QuantSafeError::InvalidDestination
    )]
    pub recipient_usdc: Option<Box<InterfaceAccount<'info, TokenAccount>>>,
    /// USDC only, when the fee is nonzero. A USDC token account owned by the treasury.
    #[account(
        mut,
        constraint = treasury_usdc.mint == config.usdc_mint @ QuantSafeError::InvalidTreasury,
        constraint = treasury_usdc.owner == config.treasury @ QuantSafeError::InvalidTreasury
    )]
    pub treasury_usdc: Option<Box<InterfaceAccount<'info, TokenAccount>>>,
    /// USDC only.
    pub token_program: Option<Interface<'info, TokenInterface>>,
}

#[derive(Accounts)]
pub struct Refill<'info> {
    #[account(seeds = [CONFIG_SEED], bump = config.bump)]
    pub config: Box<Account<'info, Config>>,
    #[account(
        mut,
        constraint = is_vault_address(&vault.key(), &vault.vault_id, vault.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub vault: Box<Account<'info, Vault>>,
    #[account(
        mut,
        has_one = vault @ QuantSafeError::InvalidAccountAddress,
        constraint = is_spend_address(&spend.key(), &spend.vault, spend.index, spend.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub spend: Box<Account<'info, SpendAccount>>,
    #[account(mut, seeds = [POLICY_SEED, spend.key().as_ref()], bump = policy.bump)]
    pub policy: Box<Account<'info, Policy>>,
    /// USDC only.
    #[account(
        address = config.usdc_mint @ QuantSafeError::InvalidMint,
        mint::token_program = token_program
    )]
    pub usdc_mint: Option<Box<InterfaceAccount<'info, Mint>>>,
    /// USDC only. The vault's USDC associated token account.
    #[account(
        mut,
        associated_token::mint = usdc_mint,
        associated_token::authority = vault,
        associated_token::token_program = token_program
    )]
    pub vault_usdc: Option<Box<InterfaceAccount<'info, TokenAccount>>>,
    /// USDC only. The spend account's USDC associated token account.
    #[account(
        mut,
        associated_token::mint = usdc_mint,
        associated_token::authority = spend,
        associated_token::token_program = token_program
    )]
    pub spend_usdc: Option<Box<InterfaceAccount<'info, TokenAccount>>>,
    /// USDC only.
    pub token_program: Option<Interface<'info, TokenInterface>>,
}

#[derive(Accounts)]
pub struct FreezeSpend<'info> {
    /// The vault guardian or the spend account's session key.
    pub authority: Signer<'info>,
    #[account(
        constraint = is_vault_address(&vault.key(), &vault.vault_id, vault.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub vault: Box<Account<'info, Vault>>,
    #[account(
        mut,
        has_one = vault @ QuantSafeError::InvalidAccountAddress,
        constraint = is_spend_address(&spend.key(), &spend.vault, spend.index, spend.bump)
            @ QuantSafeError::InvalidAccountAddress
    )]
    pub spend: Box<Account<'info, SpendAccount>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_account<R>(key: Pubkey, owner: Pubkey, data_len: usize, f: impl FnOnce(&AccountInfo) -> R) -> R {
        let mut lamports = 1_000_000u64;
        let mut data = vec![0u8; data_len];
        let info = AccountInfo::new(&key, false, true, &mut lamports, &mut data, &owner, false, 0);
        f(&info)
    }

    fn handle_address(handle: &str) -> Pubkey {
        Pubkey::find_program_address(&[HANDLE_SEED, handle.as_bytes()], &crate::ID).0
    }

    #[test]
    fn unclaimed_handle_is_free_even_when_prefunded() {
        let key = handle_address("alice");
        assert!(with_account(key, system_program::ID, 0, |i| handle_is_free(i, "alice")).unwrap());
    }

    #[test]
    fn claimed_handle_is_reported_taken_not_as_an_error() {
        // A taken handle is a skip reason for vault operations, so it must
        // come back as `false`, not as an error.
        let key = handle_address("alice");
        let len = 8 + HandleClaim::INIT_SPACE;
        assert!(!with_account(key, crate::ID, len, |i| handle_is_free(i, "alice")).unwrap());
    }

    #[test]
    fn wrong_handle_account_is_an_error() {
        let key = handle_address("bob");
        assert!(with_account(key, system_program::ID, 0, |i| handle_is_free(i, "alice")).is_err());
        assert!(with_account(key, system_program::ID, 0, |i| handle_is_free(i, "Bad")).is_err());
    }

    #[test]
    fn skip_reasons_encode_in_declaration_order() {
        assert_eq!(SkipReason::HandleTaken.try_to_vec().unwrap(), vec![0]);
        assert_eq!(SkipReason::InsufficientFunds.try_to_vec().unwrap(), vec![1]);
        assert_eq!(SkipReason::NotFrozen.try_to_vec().unwrap(), vec![2]);
    }
}
