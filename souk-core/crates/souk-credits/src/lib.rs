//! Deterministic integer credit, escrow, and Leave-One-Out (LOO) attribution engine.
//!
//! Mirrors the machine-checked invariants in `verus/souk_verified.rs`:
//! - Zero floating-point arithmetic (`u64` / `i128` exact integer math only).
//! - Total conservation invariant: `sum(balances) + sum(holds) == total_supply` after every op.
//! - Zero silent truncation or artificial participant/contribution count caps.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CreditError {
    #[error("integer overflow in credit calculation")]
    Overflow,
    #[error("insufficient available balance for {member}: need {needed}, have {available}")]
    InsufficientBalance {
        member: String,
        needed: u64,
        available: u64,
    },
    #[error("insufficient locked escrow for {sponsor}: need {needed}, held {held}")]
    InsufficientEscrow {
        sponsor: String,
        needed: u64,
        held: u64,
    },
    #[error("conservation invariant check failed")]
    ConservationViolated,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreditLedger {
    balances: BTreeMap<String, u64>,
    holds: BTreeMap<String, u64>,
    total_supply: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LooContribution {
    pub contributor: String,
    /// Exact integer metric (e.g. basis-points Sharpe * 10_000 or integer score) WITHOUT this contributor.
    pub score_without: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LooSettlementReceipt {
    pub combined_score: i64,
    pub payouts: BTreeMap<String, u64>,
    pub total_distributed: u64,
    pub refunded_to_sponsor: u64,
}

impl CreditLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn balance_of(&self, member: &str) -> u64 {
        self.balances.get(member).copied().unwrap_or(0)
    }

    pub fn hold_of(&self, member: &str) -> u64 {
        self.holds.get(member).copied().unwrap_or(0)
    }

    pub fn total_supply(&self) -> u64 {
        self.total_supply
    }

    /// Runtime audit mirror of `VerifiedCredits::conserved(&self)`.
    pub fn check_invariants(&self) -> Result<(), CreditError> {
        let mut sum: u128 = 0;
        for &b in self.balances.values() {
            sum = sum
                .checked_add(u128::from(b))
                .ok_or(CreditError::Overflow)?;
        }
        for &h in self.holds.values() {
            sum = sum
                .checked_add(u128::from(h))
                .ok_or(CreditError::Overflow)?;
        }
        if sum != u128::from(self.total_supply) {
            return Err(CreditError::ConservationViolated);
        }
        Ok(())
    }

    pub fn mint(&mut self, member: &str, amount: u64) -> Result<(), CreditError> {
        let cur = self.balance_of(member);
        let next_bal = cur.checked_add(amount).ok_or(CreditError::Overflow)?;
        let next_sup = self
            .total_supply
            .checked_add(amount)
            .ok_or(CreditError::Overflow)?;
        self.balances.insert(member.to_owned(), next_bal);
        self.total_supply = next_sup;
        self.check_invariants()
    }

    pub fn transfer(&mut self, from: &str, to: &str, amount: u64) -> Result<(), CreditError> {
        let from_bal = self.balance_of(from);
        if from_bal < amount {
            return Err(CreditError::InsufficientBalance {
                member: from.to_owned(),
                needed: amount,
                available: from_bal,
            });
        }
        if from == to {
            return Ok(());
        }
        let to_bal = self.balance_of(to);
        let next_to = to_bal.checked_add(amount).ok_or(CreditError::Overflow)?;
        self.balances.insert(from.to_owned(), from_bal - amount);
        self.balances.insert(to.to_owned(), next_to);
        self.check_invariants()
    }

    pub fn lock_escrow(&mut self, sponsor: &str, amount: u64) -> Result<(), CreditError> {
        let bal = self.balance_of(sponsor);
        if bal < amount {
            return Err(CreditError::InsufficientBalance {
                member: sponsor.to_owned(),
                needed: amount,
                available: bal,
            });
        }
        let cur_hold = self.hold_of(sponsor);
        let next_hold = cur_hold.checked_add(amount).ok_or(CreditError::Overflow)?;
        self.balances.insert(sponsor.to_owned(), bal - amount);
        self.holds.insert(sponsor.to_owned(), next_hold);
        self.check_invariants()
    }

    pub fn release_escrow(
        &mut self,
        sponsor: &str,
        recipient: &str,
        amount: u64,
    ) -> Result<(), CreditError> {
        let held = self.hold_of(sponsor);
        if held < amount {
            return Err(CreditError::InsufficientEscrow {
                sponsor: sponsor.to_owned(),
                needed: amount,
                held,
            });
        }
        let rec_bal = self.balance_of(recipient);
        let next_rec = rec_bal.checked_add(amount).ok_or(CreditError::Overflow)?;
        self.holds.insert(sponsor.to_owned(), held - amount);
        self.balances.insert(recipient.to_owned(), next_rec);
        self.check_invariants()
    }

    /// Settles an escrowed bounty pool across an arbitrary number of contributors using
    /// exact integer Leave-One-Out marginal value:
    ///   `marginal_i = max(0, combined_score - score_without_i)`
    /// If `sum(marginal_i) <= escrow_pool`, each contributor receives `marginal_i` and any
    /// unspent remainder returns to `sponsor`. If `sum(marginal_i) > escrow_pool`, payouts are
    /// pro-rata floor-divided in exact `u128` arithmetic (`floor(escrow_pool * marginal_i / sum)`)
    /// and the exact integer dust remainder returns to `sponsor`, preserving 100% credit conservation.
    pub fn settle_loo_bounty(
        &mut self,
        sponsor: &str,
        escrow_pool: u64,
        combined_score: i64,
        contributions: &[LooContribution],
    ) -> Result<LooSettlementReceipt, CreditError> {
        let held = self.hold_of(sponsor);
        if held < escrow_pool {
            return Err(CreditError::InsufficientEscrow {
                sponsor: sponsor.to_owned(),
                needed: escrow_pool,
                held,
            });
        }

        // Aggregate positive marginal contributions per unique contributor deterministically.
        let mut raw_marginals: BTreeMap<String, u128> = BTreeMap::new();
        let mut sum_marginals: u128 = 0;
        for item in contributions {
            let delta: i128 = i128::from(combined_score) - i128::from(item.score_without);
            if delta > 0 {
                let m = delta as u128;
                sum_marginals = sum_marginals.checked_add(m).ok_or(CreditError::Overflow)?;
                let entry = raw_marginals.entry(item.contributor.clone()).or_insert(0);
                *entry = entry.checked_add(m).ok_or(CreditError::Overflow)?;
            }
        }

        let mut payouts: BTreeMap<String, u64> = BTreeMap::new();
        let mut distributed: u64 = 0;
        let pool_u128 = u128::from(escrow_pool);

        for (member, marginal) in &raw_marginals {
            let share_u128 = if sum_marginals <= pool_u128 {
                *marginal
            } else {
                pool_u128
                    .checked_mul(*marginal)
                    .ok_or(CreditError::Overflow)?
                    / sum_marginals
            };
            let share = u64::try_from(share_u128).map_err(|_| CreditError::Overflow)?;
            if share > 0 {
                self.release_escrow(sponsor, member, share)?;
                payouts.insert(member.clone(), share);
                distributed = distributed
                    .checked_add(share)
                    .ok_or(CreditError::Overflow)?;
            }
        }

        let refund = escrow_pool - distributed;
        if refund > 0 {
            self.release_escrow(sponsor, sponsor, refund)?;
        }
        self.check_invariants()?;

        Ok(LooSettlementReceipt {
            combined_score,
            payouts,
            total_distributed: distributed,
            refunded_to_sponsor: refund,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loo_bounty_conserves_every_single_credit_under_scaling_and_negative_signals() {
        let mut ledger = CreditLedger::new();
        ledger.mint("sponsor", 1_000).unwrap();
        ledger.lock_escrow("sponsor", 500).unwrap();

        let receipt = ledger
            .settle_loo_bounty(
                "sponsor",
                500,
                1_800,
                &[
                    // +600 marginal
                    LooContribution {
                        contributor: "quant_a".into(),
                        score_without: 1_200,
                    },
                    // +300 marginal
                    LooContribution {
                        contributor: "quant_b".into(),
                        score_without: 1_500,
                    },
                    // -200 marginal (harmful/noisy alpha -> 0 payout!)
                    LooContribution {
                        contributor: "noisy_c".into(),
                        score_without: 2_000,
                    },
                ],
            )
            .unwrap();

        // 600 + 300 = 900 > 500 pool -> pro-rata floor: floor(500*600/900)=333, floor(500*300/900)=166, refund=1
        assert_eq!(receipt.payouts.get("quant_a"), Some(&333));
        assert_eq!(receipt.payouts.get("quant_b"), Some(&166));
        assert_eq!(receipt.payouts.get("noisy_c"), None);
        assert_eq!(receipt.total_distributed, 499);
        assert_eq!(receipt.refunded_to_sponsor, 1);
        assert_eq!(ledger.hold_of("sponsor"), 0);
        assert_eq!(ledger.balance_of("sponsor"), 501);
        assert_eq!(ledger.total_supply(), 1_000);
        ledger.check_invariants().unwrap();
    }
}
