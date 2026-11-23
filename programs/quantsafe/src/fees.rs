//! Protocol fee quote.
//!
//! `fee = min(amount * fee_bps / 10_000, cap)`, where a cap of zero means no
//! cap. The product runs in u128 and the division truncates, which favours the
//! payer. The fee is charged on top of the amount, on `spend_transfer` and on
//! vault withdrawals only. Every other instruction is free.

use anchor_lang::prelude::*;

use crate::errors::QuantSafeError;
use crate::schema::{Asset, Config, BPS_DENOMINATOR};

/// Fee owed on a transfer of `amount` at `fee_bps`, limited to `cap` when
/// `cap` is nonzero.
pub fn quote_fee(amount: u64, fee_bps: u16, cap: u64) -> Result<u64> {
    let raw = u128::from(amount)
        .checked_mul(u128::from(fee_bps))
        .ok_or(QuantSafeError::MathOverflow)?
        / BPS_DENOMINATOR;
    let fee = u64::try_from(raw).map_err(|_| QuantSafeError::MathOverflow)?;
    Ok(if cap != 0 { fee.min(cap) } else { fee })
}

/// `amount + fee`, failing on overflow.
pub fn total_with_fee(amount: u64, fee: u64) -> Result<u64> {
    Ok(amount
        .checked_add(fee)
        .ok_or(QuantSafeError::MathOverflow)?)
}

impl Config {
    /// Fee and total debit for sending `amount` of `asset` at the configured
    /// rate and cap. Returns `(fee, amount + fee)`.
    pub fn quote(&self, asset: Asset, amount: u64) -> Result<(u64, u64)> {
        let fee = quote_fee(amount, self.fee_bps, self.fee_cap(asset))?;
        Ok((fee, total_with_fee(amount, fee)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_rates() {
        assert_eq!(quote_fee(1_000_000, 10, 0).unwrap(), 1_000);
        assert_eq!(quote_fee(1_000_000, 100, 0).unwrap(), 10_000);
        assert_eq!(quote_fee(1_000_000, 0, 0).unwrap(), 0);
        assert_eq!(quote_fee(0, 100, 0).unwrap(), 0);
    }

    #[test]
    fn truncates_toward_payer() {
        assert_eq!(quote_fee(999, 10, 0).unwrap(), 0);
        assert_eq!(quote_fee(1_000, 10, 0).unwrap(), 1);
        assert_eq!(quote_fee(19_999, 10, 0).unwrap(), 19);
    }

    #[test]
    fn cap_applies_only_when_nonzero() {
        assert_eq!(quote_fee(1_000_000_000, 100, 5_000).unwrap(), 5_000);
        assert_eq!(quote_fee(1_000_000_000, 100, 0).unwrap(), 10_000_000);
        assert_eq!(quote_fee(100_000, 100, 5_000).unwrap(), 1_000);
    }

    #[test]
    fn no_overflow_at_extremes() {
        assert_eq!(quote_fee(u64::MAX, 100, 0).unwrap(), u64::MAX / 100);
        // A rate above 100% on the largest amount does not fit in u64.
        assert!(quote_fee(u64::MAX, u16::MAX, 0).is_err());
        assert_eq!(quote_fee(u64::MAX, 100, 7).unwrap(), 7);
    }

    #[test]
    fn total_overflow_is_an_error() {
        assert_eq!(total_with_fee(10, 1).unwrap(), 11);
        assert!(total_with_fee(u64::MAX, 1).is_err());
    }

    fn config(fee_bps: u16, fee_cap_sol: u64, fee_cap_usdc: u64) -> Config {
        Config {
            admin: Pubkey::default(),
            pending_admin: None,
            usdc_mint: Pubkey::default(),
            treasury: Pubkey::default(),
            fee_bps,
            fee_cap_sol,
            fee_cap_usdc,
            vault_cap_sol: 0,
            vault_cap_usdc: 0,
            deposits_paused: false,
            spend_paused: false,
            bump: 0,
        }
    }

    #[test]
    fn config_quote_uses_the_asset_cap() {
        let c = config(10, 10_000_000, 1_000_000);
        assert_eq!(c.quote(Asset::Usdc, 50_000_000).unwrap(), (50_000, 50_050_000));
        assert_eq!(
            c.quote(Asset::Usdc, 5_000_000_000).unwrap(),
            (1_000_000, 5_001_000_000)
        );
        assert_eq!(
            c.quote(Asset::Sol, 200_000_000_000).unwrap(),
            (10_000_000, 200_010_000_000)
        );
        assert!(config(100, 0, 0).quote(Asset::Sol, u64::MAX).is_err());
    }
}
