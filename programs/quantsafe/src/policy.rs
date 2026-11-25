//! Spend policy checks, fixed time windows and refill math.

use anchor_lang::prelude::*;

use crate::errors::QuantSafeError;
use crate::ops::PolicyParams;
use crate::schema::{
    Asset, AssetLimits, Policy, RefillRule, DAY_SECONDS, MAX_ALLOWLIST, MAX_LABEL_LEN, WEEK_SECONDS,
};

/// Validates policy parameters before they are applied. Clients should run the
/// same checks before signing, because an operation that fails here after its
/// signature is published cannot be replaced without reusing the one time key.
///
/// Rules, all failing with `InvalidPolicy`:
/// 1. The allowlist has at most 8 entries, no duplicates and no default key.
/// 2. For each asset, a disabled asset (`per_tx == 0`) has `daily == 0`,
///    `weekly == 0` and an all zero refill rule.
/// 3. For each enabled asset, `per_tx <= daily` when `daily != 0`,
///    `per_tx <= weekly` when `weekly != 0`, and `daily <= weekly` when both
///    are nonzero.
/// 4. A refill rule with `target_balance == 0` (refills off) has
///    `max_per_refill == 0` and `max_per_day == 0`.
/// 5. A refill rule that is on has `max_per_refill <= target_balance` when
///    `max_per_refill != 0`, and `max_per_refill <= max_per_day` when both are
///    nonzero.
/// 6. `session_expires_at >= 0`.
pub fn validate_policy_params(params: &PolicyParams) -> Result<()> {
    let allow = &params.allowlist;
    require!(allow.len() <= MAX_ALLOWLIST, QuantSafeError::InvalidPolicy);
    for (i, key) in allow.iter().enumerate() {
        require!(*key != Pubkey::default(), QuantSafeError::InvalidPolicy);
        require!(!allow[..i].contains(key), QuantSafeError::InvalidPolicy);
    }
    validate_asset(&params.sol, &params.refill_sol)?;
    validate_asset(&params.usdc, &params.refill_usdc)?;
    require!(
        params.session_expires_at >= 0,
        QuantSafeError::InvalidPolicy
    );
    Ok(())
}

fn validate_asset(limits: &AssetLimits, refill: &RefillRule) -> Result<()> {
    if limits.per_tx == 0 {
        require!(
            limits.daily == 0 && limits.weekly == 0 && *refill == RefillRule::default(),
            QuantSafeError::InvalidPolicy
        );
        return Ok(());
    }
    if limits.daily != 0 {
        require!(limits.per_tx <= limits.daily, QuantSafeError::InvalidPolicy);
    }
    if limits.weekly != 0 {
        require!(
            limits.per_tx <= limits.weekly,
            QuantSafeError::InvalidPolicy
        );
        if limits.daily != 0 {
            require!(limits.daily <= limits.weekly, QuantSafeError::InvalidPolicy);
        }
    }
    if refill.target_balance == 0 {
        require!(
            refill.max_per_refill == 0 && refill.max_per_day == 0,
            QuantSafeError::InvalidPolicy
        );
    } else if refill.max_per_refill != 0 {
        require!(
            refill.max_per_refill <= refill.target_balance,
            QuantSafeError::InvalidPolicy
        );
        if refill.max_per_day != 0 {
            require!(
                refill.max_per_refill <= refill.max_per_day,
                QuantSafeError::InvalidPolicy
            );
        }
    }
    Ok(())
}

/// Validates a spend account label: 1 to 32 bytes.
pub fn validate_label(label: &str) -> Result<()> {
    require!(
        !label.is_empty() && label.len() <= MAX_LABEL_LEN,
        QuantSafeError::InvalidPolicy
    );
    Ok(())
}

/// True when a window that started at `start` has run for at least `length`
/// seconds at time `now`. A clock that reads earlier than `start` never rolls.
fn window_elapsed(start: i64, now: i64, length: i64) -> bool {
    now.checked_sub(start).is_some_and(|d| d >= length)
}

impl Policy {
    /// Fresh policy from parameters. All windows start at `now`.
    pub fn from_params(params: &PolicyParams, now: i64, bump: u8) -> Self {
        let mut policy = Policy {
            sol: AssetLimits::default(),
            usdc: AssetLimits::default(),
            allowlist: Vec::new(),
            refill_sol: RefillRule::default(),
            refill_usdc: RefillRule::default(),
            day_start: now,
            week_start: now,
            day_spent: [0; 2],
            week_spent: [0; 2],
            refill_day_start: now,
            refilled_today: [0; 2],
            bump,
        };
        policy.apply_params(params);
        policy
    }

    /// Replaces limits, allowlist and refill rules. Window counters are kept.
    pub fn apply_params(&mut self, params: &PolicyParams) {
        self.sol = params.sol;
        self.usdc = params.usdc;
        self.allowlist = params.allowlist.clone();
        self.refill_sol = params.refill_sol;
        self.refill_usdc = params.refill_usdc;
    }

    pub fn limits(&self, asset: Asset) -> &AssetLimits {
        match asset {
            Asset::Sol => &self.sol,
            Asset::Usdc => &self.usdc,
        }
    }

    pub fn refill_rule(&self, asset: Asset) -> &RefillRule {
        match asset {
            Asset::Sol => &self.refill_sol,
            Asset::Usdc => &self.refill_usdc,
        }
    }

    /// Starts new day and week spend windows when the current ones have run out.
    pub fn roll_spend_windows(&mut self, now: i64) {
        if window_elapsed(self.day_start, now, DAY_SECONDS) {
            self.day_start = now;
            self.day_spent = [0; 2];
        }
        if window_elapsed(self.week_start, now, WEEK_SECONDS) {
            self.week_start = now;
            self.week_spent = [0; 2];
        }
    }

    /// Starts a new refill day window when the current one has run out.
    pub fn roll_refill_window(&mut self, now: i64) {
        if window_elapsed(self.refill_day_start, now, DAY_SECONDS) {
            self.refill_day_start = now;
            self.refilled_today = [0; 2];
        }
    }

    /// Runs the policy checks of `spend_transfer` in order: asset enabled,
    /// nonzero amount, per transaction limit, window roll, daily limit, weekly
    /// limit, allowlist. Counters are not changed; call `record_spend` once
    /// the balance check has passed.
    pub fn authorize_spend(
        &mut self,
        asset: Asset,
        amount: u64,
        recipient: &Pubkey,
        now: i64,
    ) -> Result<()> {
        let limits = *self.limits(asset);
        require!(limits.per_tx != 0, QuantSafeError::AssetNotAllowed);
        require!(amount > 0, QuantSafeError::ZeroAmount);
        require!(amount <= limits.per_tx, QuantSafeError::PerTransactionLimit);
        self.roll_spend_windows(now);
        let i = asset.index();
        if limits.daily != 0 {
            let total = self.day_spent[i]
                .checked_add(amount)
                .ok_or(QuantSafeError::MathOverflow)?;
            require!(total <= limits.daily, QuantSafeError::DailyLimit);
        }
        if limits.weekly != 0 {
            let total = self.week_spent[i]
                .checked_add(amount)
                .ok_or(QuantSafeError::MathOverflow)?;
            require!(total <= limits.weekly, QuantSafeError::WeeklyLimit);
        }
        if !self.allowlist.is_empty() {
            require!(
                self.allowlist.contains(recipient),
                QuantSafeError::RecipientNotAllowed
            );
        }
        Ok(())
    }

    /// Largest single transfer of `asset` the limits allow at `now`: the per
    /// transaction limit, reduced by what is already spent in the day and week
    /// windows. A window that has run out counts as empty. Zero when the asset
    /// is disabled. Read only; the allowlist and balance are not considered.
    pub fn spendable_now(&self, asset: Asset, now: i64) -> u64 {
        let limits = self.limits(asset);
        if limits.per_tx == 0 {
            return 0;
        }
        let i = asset.index();
        let mut max = limits.per_tx;
        if limits.daily != 0 {
            let spent = if window_elapsed(self.day_start, now, DAY_SECONDS) {
                0
            } else {
                self.day_spent[i]
            };
            max = max.min(limits.daily.saturating_sub(spent));
        }
        if limits.weekly != 0 {
            let spent = if window_elapsed(self.week_start, now, WEEK_SECONDS) {
                0
            } else {
                self.week_spent[i]
            };
            max = max.min(limits.weekly.saturating_sub(spent));
        }
        max
    }

    /// Adds a sent amount to the day and week counters.
    pub fn record_spend(&mut self, asset: Asset, amount: u64) -> Result<()> {
        let i = asset.index();
        self.day_spent[i] = self.day_spent[i]
            .checked_add(amount)
            .ok_or(QuantSafeError::MathOverflow)?;
        self.week_spent[i] = self.week_spent[i]
            .checked_add(amount)
            .ok_or(QuantSafeError::MathOverflow)?;
        Ok(())
    }

    /// Adds a refilled amount to the refill day counter.
    pub fn record_refill(&mut self, asset: Asset, amount: u64) -> Result<()> {
        let i = asset.index();
        self.refilled_today[i] = self.refilled_today[i]
            .checked_add(amount)
            .ok_or(QuantSafeError::MathOverflow)?;
        Ok(())
    }
}

/// Amount a refill moves:
/// `min(target - spend_balance, max_per_refill, max_per_day - refilled_today,
/// vault_available)`, where a zero `max_per_refill` or `max_per_day` means no
/// such cap and every subtraction saturates at zero.
pub fn refill_amount(
    rule: &RefillRule,
    spend_balance: u64,
    refilled_today: u64,
    vault_available: u64,
) -> u64 {
    let mut amount = rule.target_balance.saturating_sub(spend_balance);
    if rule.max_per_refill != 0 {
        amount = amount.min(rule.max_per_refill);
    }
    if rule.max_per_day != 0 {
        amount = amount.min(rule.max_per_day.saturating_sub(refilled_today));
    }
    amount.min(vault_available)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(per_tx: u64, daily: u64, weekly: u64) -> AssetLimits {
        AssetLimits {
            per_tx,
            daily,
            weekly,
        }
    }

    fn rule(target: u64, per: u64, day: u64) -> RefillRule {
        RefillRule {
            target_balance: target,
            max_per_refill: per,
            max_per_day: day,
        }
    }

    fn params() -> PolicyParams {
        PolicyParams {
            sol: limits(10, 30, 100),
            usdc: limits(5_000_000, 50_000_000, 0),
            allowlist: vec![],
            refill_sol: rule(50, 20, 40),
            refill_usdc: RefillRule::default(),
            session_expires_at: 0,
        }
    }

    fn is(r: Result<()>, e: QuantSafeError) -> bool {
        match r {
            Err(err) => err == e.into(),
            Ok(()) => false,
        }
    }

    #[test]
    fn valid_params_pass() {
        validate_policy_params(&params()).unwrap();
        validate_policy_params(&PolicyParams::default()).unwrap();
    }

    #[test]
    fn invalid_params_rejected() {
        let bad = |f: &dyn Fn(&mut PolicyParams)| {
            let mut p = params();
            f(&mut p);
            is(validate_policy_params(&p), QuantSafeError::InvalidPolicy)
        };
        assert!(bad(
            &|p| p.allowlist = (0..9).map(|_| Pubkey::new_unique()).collect()
        ));
        assert!(bad(&|p| p.allowlist = vec![Pubkey::default()]));
        assert!(bad(&|p| {
            let k = Pubkey::new_unique();
            p.allowlist = vec![k, k];
        }));
        assert!(bad(&|p| p.sol = limits(0, 1, 0)));
        assert!(bad(&|p| p.sol = limits(0, 0, 1)));
        assert!(bad(&|p| p.sol = limits(0, 0, 0))); // refill on for a disabled asset
        assert!(bad(&|p| p.sol = limits(31, 30, 100)));
        assert!(bad(&|p| p.sol = limits(10, 0, 9)));
        assert!(bad(&|p| p.sol = limits(10, 200, 100)));
        assert!(bad(&|p| p.refill_usdc = rule(0, 1, 0)));
        assert!(bad(&|p| p.refill_usdc = rule(0, 0, 1)));
        assert!(bad(&|p| p.refill_sol = rule(50, 51, 0)));
        assert!(bad(&|p| p.refill_sol = rule(50, 20, 10)));
        assert!(bad(&|p| p.session_expires_at = -1));
        // Allowed edge cases.
        assert!(!bad(
            &|p| p.allowlist = (0..8).map(|_| Pubkey::new_unique()).collect()
        ));
        assert!(!bad(&|p| p.refill_sol = rule(50, 0, 0)));
        assert!(!bad(&|p| p.refill_sol = rule(50, 50, 50)));
        assert!(!bad(&|p| p.sol = limits(10, 10, 10)));
    }

    #[test]
    fn labels() {
        validate_label("agent").unwrap();
        validate_label(&"x".repeat(32)).unwrap();
        assert!(validate_label("").is_err());
        assert!(validate_label(&"x".repeat(33)).is_err());
    }

    #[test]
    fn spend_checks_in_order() {
        let r = Pubkey::new_unique();
        let mut p = Policy::from_params(&params(), 1_000, 255);
        let mut disabled = params();
        disabled.usdc = limits(0, 0, 0);
        p.apply_params(&disabled);
        assert!(is(
            p.authorize_spend(Asset::Usdc, 1, &r, 1_000),
            QuantSafeError::AssetNotAllowed
        ));
        assert!(is(
            p.authorize_spend(Asset::Sol, 0, &r, 1_000),
            QuantSafeError::ZeroAmount
        ));
        assert!(is(
            p.authorize_spend(Asset::Sol, 11, &r, 1_000),
            QuantSafeError::PerTransactionLimit
        ));
        for _ in 0..3 {
            p.authorize_spend(Asset::Sol, 10, &r, 1_000).unwrap();
            p.record_spend(Asset::Sol, 10).unwrap();
        }
        assert!(is(
            p.authorize_spend(Asset::Sol, 1, &r, 1_000),
            QuantSafeError::DailyLimit
        ));
        assert!(is(
            p.authorize_spend(Asset::Sol, 1, &r, 1_000 + DAY_SECONDS - 1),
            QuantSafeError::DailyLimit
        ));
        // A new day window opens after exactly one day.
        p.authorize_spend(Asset::Sol, 1, &r, 1_000 + DAY_SECONDS)
            .unwrap();
        assert_eq!(p.day_start, 1_000 + DAY_SECONDS);
        assert_eq!(p.day_spent, [0, 0]);
        assert_eq!(p.week_spent[0], 30);
    }

    #[test]
    fn weekly_limit_and_week_roll() {
        let r = Pubkey::new_unique();
        let mut p = Policy::from_params(&params(), 0, 255);
        let mut t = 0;
        let mut sent = 0;
        while sent < 100 {
            p.authorize_spend(Asset::Sol, 10, &r, t).unwrap();
            p.record_spend(Asset::Sol, 10).unwrap();
            sent += 10;
            if p.day_spent[0] == 30 {
                t += DAY_SECONDS;
            }
        }
        assert!(t < WEEK_SECONDS);
        assert!(is(
            p.authorize_spend(Asset::Sol, 10, &r, t),
            QuantSafeError::WeeklyLimit
        ));
        p.authorize_spend(Asset::Sol, 10, &r, WEEK_SECONDS).unwrap();
        assert_eq!(p.week_spent, [0, 0]);
    }

    #[test]
    fn clock_before_window_start_does_not_roll() {
        let mut p = Policy::from_params(&params(), 10_000, 255);
        p.day_spent = [5, 0];
        p.roll_spend_windows(9_000);
        assert_eq!(p.day_spent, [5, 0]);
        p.roll_spend_windows(i64::MIN);
        assert_eq!(p.day_spent, [5, 0]);
    }

    #[test]
    fn allowlist_enforced() {
        let ok = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        let mut pp = params();
        pp.allowlist = vec![ok];
        let mut p = Policy::from_params(&pp, 0, 255);
        p.authorize_spend(Asset::Sol, 1, &ok, 0).unwrap();
        assert!(is(
            p.authorize_spend(Asset::Sol, 1, &other, 0),
            QuantSafeError::RecipientNotAllowed
        ));
    }

    #[test]
    fn update_keeps_counters() {
        let mut p = Policy::from_params(&params(), 0, 255);
        p.record_spend(Asset::Sol, 7).unwrap();
        p.record_refill(Asset::Sol, 3).unwrap();
        let mut pp = params();
        pp.sol = limits(1, 1, 1);
        p.apply_params(&pp);
        assert_eq!(p.sol, limits(1, 1, 1));
        assert_eq!(p.day_spent[0], 7);
        assert_eq!(p.week_spent[0], 7);
        assert_eq!(p.refilled_today[0], 3);
    }

    #[test]
    fn refill_math() {
        // Tops up to target.
        assert_eq!(refill_amount(&rule(100, 0, 0), 30, 0, 1_000), 70);
        // Already at or above target.
        assert_eq!(refill_amount(&rule(100, 0, 0), 100, 0, 1_000), 0);
        assert_eq!(refill_amount(&rule(100, 0, 0), 150, 0, 1_000), 0);
        // Per refill cap.
        assert_eq!(refill_amount(&rule(100, 25, 0), 0, 0, 1_000), 25);
        // Per day cap, partly used and fully used.
        assert_eq!(refill_amount(&rule(100, 0, 60), 0, 50, 1_000), 10);
        assert_eq!(refill_amount(&rule(100, 0, 60), 0, 60, 1_000), 0);
        assert_eq!(refill_amount(&rule(100, 0, 60), 0, 70, 1_000), 0);
        // Vault balance limits it.
        assert_eq!(refill_amount(&rule(100, 0, 0), 0, 0, 40), 40);
        assert_eq!(refill_amount(&rule(100, 0, 0), 0, 0, 0), 0);
        // Everything combined.
        assert_eq!(refill_amount(&rule(1_000, 300, 500), 100, 350, 10_000), 150);
    }

    #[test]
    fn refill_window_rolls() {
        let mut p = Policy::from_params(&params(), 0, 255);
        p.record_refill(Asset::Usdc, 9).unwrap();
        p.roll_refill_window(DAY_SECONDS - 1);
        assert_eq!(p.refilled_today, [0, 9]);
        p.roll_refill_window(DAY_SECONDS);
        assert_eq!(p.refilled_today, [0, 0]);
        assert_eq!(p.refill_day_start, DAY_SECONDS);
    }

    #[test]
    fn counter_overflow_is_an_error() {
        let mut p = Policy::from_params(&params(), 0, 255);
        p.week_spent = [u64::MAX, 0];
        assert!(p.record_spend(Asset::Sol, 1).is_err());
    }

    #[test]
    fn spendable_now_tracks_windows() {
        let mut p = Policy::from_params(&params(), 1_000, 0);
        assert_eq!(p.spendable_now(Asset::Sol, 1_000), 10);
        p.record_spend(Asset::Sol, 25).unwrap();
        assert_eq!(p.spendable_now(Asset::Sol, 1_000), 5);
        p.record_spend(Asset::Sol, 5).unwrap();
        assert_eq!(p.spendable_now(Asset::Sol, 1_000 + DAY_SECONDS - 1), 0);
        assert_eq!(p.spendable_now(Asset::Sol, 1_000 + DAY_SECONDS), 10);
        // Reading does not roll the windows.
        assert_eq!(p.day_spent[Asset::Sol.index()], 30);

        p.week_spent[Asset::Sol.index()] = 96;
        assert_eq!(p.spendable_now(Asset::Sol, 1_000 + DAY_SECONDS), 4);
        assert_eq!(p.spendable_now(Asset::Sol, 1_000 + WEEK_SECONDS), 10);
    }

    #[test]
    fn spendable_now_is_zero_for_a_disabled_asset() {
        let mut params = params();
        params.usdc = AssetLimits::default();
        let p = Policy::from_params(&params, 0, 0);
        assert_eq!(p.spendable_now(Asset::Usdc, 0), 0);
    }
}
