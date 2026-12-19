//! Machine-checked Verus formal proofs for `souk-core` kernel invariants.
//!
//! Verified properties:
//! 1. Append-only ledger monotonicity & immutable prefix preservation (`VerifiedLedger`).
//! 2. Integer credit & escrow balance conservation (`sum(balances) + sum(holds) == total_supply`)
//!    with explicit checked-overflow refusal and exact integer Leave-One-Out (LOO) payout bounds
//!    (`VerifiedCredits`).
//! 3. Programmable governance timelock monotonicity, 0-second solo creator grace, 0-second
//!    key-only rotation isolation (`code_hash` unchanged), member withdrawal window guarantee,
//!    and one-way ratchet enforcement (`VerifiedGovernance`).
//! 4. Finite-vocabulary outbound `Egress` bit-bound capacity guard (`emitted_bits <= max_bits`)
//!    blocking arbitrary exfiltration over scalar/categorical room outputs (`VerifiedEgress`).

use vstd::prelude::*;

verus! {

// ============================================================================
// 1. Append-Only Event Ledger Invariants
// ============================================================================

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct VerifiedEventHeader {
    pub seq: u64,
    pub sender_id: u64,
    pub payload_digest: u64,
    pub withdrawn: bool,
}

pub struct VerifiedLedger {
    pub events: Vec<VerifiedEventHeader>,
    pub next_seq: u64,
}

impl VerifiedLedger {
    pub closed spec fn wf(&self) -> bool {
        &&& self.next_seq as int == self.events@.len()
        &&& forall|i: int| 0 <= i < self.events@.len() ==>
            (#[trigger] self.events@[i]).seq as int == i
    }

    pub open spec fn view(&self) -> Seq<VerifiedEventHeader> {
        self.events@
    }

    pub fn new() -> (out: Self)
        ensures
            out.wf(),
            out.view().len() == 0,
    {
        VerifiedLedger { events: Vec::new(), next_seq: 0 }
    }

    pub fn append(&mut self, sender_id: u64, payload_digest: u64) -> (res: Result<u64, ()>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match res {
                Ok(assigned_seq) => {
                    &&& assigned_seq as int == old(self).view().len()
                    &&& final(self).view().len() == old(self).view().len() + 1
                    &&& forall|i: int| 0 <= i < old(self).view().len() ==>
                        final(self).view()[i] == old(self).view()[i]
                    &&& final(self).view()[assigned_seq as int] == (VerifiedEventHeader {
                        seq: assigned_seq,
                        sender_id,
                        payload_digest,
                        withdrawn: false,
                    })
                }
                Err(()) => {
                    &&& (old(self).next_seq == u64::MAX || old(self).view().len() == usize::MAX)
                    &&& final(self).view() == old(self).view()
                }
            },
    {
        if self.next_seq == u64::MAX || self.events.len() == usize::MAX {
            return Err(());
        }
        let seq = self.next_seq;
        let hdr = VerifiedEventHeader {
            seq,
            sender_id,
            payload_digest,
            withdrawn: false,
        };
        self.events.push(hdr);
        self.next_seq = seq + 1;
        Ok(seq)
    }

    /// Member data withdrawal tombstones only that member's payload while preserving
    /// sequence numbers, sender attribution, and all other members' records verbatim.
    pub fn withdraw_entry(&mut self, idx: usize, caller_id: u64) -> (ok: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).view().len() == old(self).view().len(),
            ok ==> {
                &&& (idx as int) < final(self).view().len()
                &&& old(self).view()[idx as int].sender_id == caller_id
                &&& final(self).view()[idx as int].withdrawn
                &&& final(self).view()[idx as int].payload_digest == 0
                &&& final(self).view()[idx as int].seq == old(self).view()[idx as int].seq
                &&& forall|j: int| 0 <= j < final(self).view().len() && j != idx as int ==>
                    final(self).view()[j] == old(self).view()[j]
            },
            !ok ==> final(self).view() == old(self).view(),
    {
        if idx >= self.events.len() {
            return false;
        }
        let cur = self.events[idx];
        if cur.sender_id != caller_id {
            return false;
        }
        let tomb = VerifiedEventHeader {
            seq: cur.seq,
            sender_id: cur.sender_id,
            payload_digest: 0,
            withdrawn: true,
        };
        self.events.set(idx, tomb);
        true
    }
}

// ============================================================================
// 2. Integer Credit & Escrow Conservation + LOO Attribution Bounds
// ============================================================================

pub open spec fn sum_u64_seq(s: Seq<u64>) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        sum_u64_seq(s.drop_last()) + (s.last() as nat)
    }
}

proof fn lemma_sum_set(s: Seq<u64>, idx: int, new_val: u64)
    requires
        0 <= idx < s.len(),
    ensures
        sum_u64_seq(s.update(idx, new_val)) + (s[idx] as nat)
            == sum_u64_seq(s) + (new_val as nat),
    decreases s.len(),
{
    if idx == s.len() - 1 {
        assert(s.update(idx, new_val).drop_last() =~= s.drop_last());
    } else {
        assert(s.update(idx, new_val).drop_last() =~= s.drop_last().update(idx, new_val));
        assert(s.update(idx, new_val).last() == s.last());
        lemma_sum_set(s.drop_last(), idx, new_val);
    }
}

proof fn lemma_sum_push_zero(s: Seq<u64>)
    ensures
        sum_u64_seq(s.push(0u64)) == sum_u64_seq(s),
{
    assert(s.push(0u64).drop_last() =~= s);
}

pub struct VerifiedCredits {
    pub balances: Vec<u64>,
    pub holds: Vec<u64>,
    pub total_supply: u64,
}

impl VerifiedCredits {
    pub open spec fn conserved(&self) -> bool {
        &&& self.balances@.len() == self.holds@.len()
        &&& sum_u64_seq(self.balances@) + sum_u64_seq(self.holds@) == self.total_supply as nat
    }

    pub fn new() -> (out: Self)
        ensures
            out.conserved(),
            out.total_supply == 0,
    {
        VerifiedCredits { balances: Vec::new(), holds: Vec::new(), total_supply: 0 }
    }

    pub fn add_account(&mut self) -> (account_idx: usize)
        requires
            old(self).conserved(),
        ensures
            final(self).conserved(),
            account_idx == old(self).balances@.len(),
            final(self).balances@.len() == old(self).balances@.len() + 1,
            final(self).total_supply == old(self).total_supply,
    {
        let idx = self.balances.len();
        proof {
            lemma_sum_push_zero(self.balances@);
            lemma_sum_push_zero(self.holds@);
        }
        self.balances.push(0);
        self.holds.push(0);
        idx
    }

    pub fn mint(&mut self, account: usize, amount: u64) -> (ok: bool)
        requires
            old(self).conserved(),
            account < old(self).balances@.len(),
        ensures
            final(self).conserved(),
            ok ==> {
                &&& final(self).total_supply as nat == old(self).total_supply as nat + amount as nat
                &&& final(self).balances@[account as int] as nat
                    == old(self).balances@[account as int] as nat + amount as nat
            },
            !ok ==> {
                &&& final(self).balances@ == old(self).balances@
                &&& final(self).holds@ == old(self).holds@
                &&& final(self).total_supply == old(self).total_supply
            },
    {
        let cur = self.balances[account];
        if cur > u64::MAX - amount || self.total_supply > u64::MAX - amount {
            return false;
        }
        let next_bal = cur + amount;
        let next_sup = self.total_supply + amount;
        proof {
            lemma_sum_set(self.balances@, account as int, next_bal);
        }
        self.balances.set(account, next_bal);
        self.total_supply = next_sup;
        true
    }

    pub fn transfer(&mut self, from: usize, to: usize, amount: u64) -> (ok: bool)
        requires
            old(self).conserved(),
            from < old(self).balances@.len(),
            to < old(self).balances@.len(),
        ensures
            final(self).conserved(),
            final(self).total_supply == old(self).total_supply,
            !ok ==> final(self).balances@ == old(self).balances@ && final(self).holds@ == old(self).holds@,
    {
        if from == to {
            return self.balances[from] >= amount;
        }
        let from_bal = self.balances[from];
        let to_bal = self.balances[to];
        if from_bal < amount || to_bal > u64::MAX - amount {
            return false;
        }
        let next_from = from_bal - amount;
        let next_to = to_bal + amount;
        proof {
            lemma_sum_set(self.balances@, from as int, next_from);
            let mid = self.balances@.update(from as int, next_from);
            assert(mid[to as int] == to_bal);
            lemma_sum_set(mid, to as int, next_to);
        }
        self.balances.set(from, next_from);
        self.balances.set(to, next_to);
        true
    }

    pub fn lock_escrow(&mut self, account: usize, amount: u64) -> (ok: bool)
        requires
            old(self).conserved(),
            account < old(self).balances@.len(),
        ensures
            final(self).conserved(),
            final(self).total_supply == old(self).total_supply,
            ok ==> {
                &&& final(self).balances@[account as int] == old(self).balances@[account as int] - amount
                &&& final(self).holds@[account as int] == old(self).holds@[account as int] + amount
            },
            !ok ==> final(self).balances@ == old(self).balances@ && final(self).holds@ == old(self).holds@,
    {
        let bal = self.balances[account];
        let hold = self.holds[account];
        if bal < amount || hold > u64::MAX - amount {
            return false;
        }
        let next_bal = bal - amount;
        let next_hold = hold + amount;
        proof {
            lemma_sum_set(self.balances@, account as int, next_bal);
            lemma_sum_set(self.holds@, account as int, next_hold);
        }
        self.balances.set(account, next_bal);
        self.holds.set(account, next_hold);
        true
    }

    pub fn release_escrow(&mut self, sponsor: usize, recipient: usize, amount: u64) -> (ok: bool)
        requires
            old(self).conserved(),
            sponsor < old(self).balances@.len(),
            recipient < old(self).balances@.len(),
        ensures
            final(self).conserved(),
            final(self).total_supply == old(self).total_supply,
            ok ==> {
                &&& final(self).holds@[sponsor as int] == old(self).holds@[sponsor as int] - amount
                &&& final(self).balances@[recipient as int]
                    == old(self).balances@[recipient as int] + amount
            },
            !ok ==> final(self).balances@ == old(self).balances@ && final(self).holds@ == old(self).holds@,
    {
        let hold = self.holds[sponsor];
        let rec_bal = self.balances[recipient];
        if hold < amount || rec_bal > u64::MAX - amount {
            return false;
        }
        let next_hold = hold - amount;
        let next_rec = rec_bal + amount;
        proof {
            lemma_sum_set(self.holds@, sponsor as int, next_hold);
            lemma_sum_set(self.balances@, recipient as int, next_rec);
        }
        self.holds.set(sponsor, next_hold);
        self.balances.set(recipient, next_rec);
        true
    }
}

/// Deterministic integer Leave-One-Out marginal payout:
/// `max(0, v_all - v_without)` clamped to `pool_cap`, with zero floating-point arithmetic.
pub fn loo_marginal_payout(v_all: i64, v_without: i64, pool_cap: u64) -> (payout: u64)
    ensures
        payout <= pool_cap,
        v_all <= v_without ==> payout == 0,
        v_all > v_without ==> (
            payout as int == v_all as int - v_without as int
            || payout == pool_cap
        ),
{
    if v_all <= v_without {
        return 0;
    }
    let diff_i128: i128 = (v_all as i128) - (v_without as i128);
    if diff_i128 >= (pool_cap as i128) {
        pool_cap
    } else {
        diff_i128 as u64
    }
}

// ============================================================================
// 3. Programmable Governance Timelock & Withdrawal Window Invariants
// ============================================================================

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct VerifiedGovernancePolicy {
    pub min_notice_secs: u64,
    pub allow_zero_when_solo: bool,
    pub allow_zero_keys_only: bool,
    pub ratchet_only: bool,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct VerifiedRevisionPlan {
    pub activate_at: u64,
    pub code_hash: u64,
    pub requires_notice: bool,
}

pub fn plan_revision(
    policy: VerifiedGovernancePolicy,
    now_secs: u64,
    non_creator_members: u64,
    current_code_hash: u64,
    proposed_code_hash: u64,
    keys_only: bool,
) -> (res: Result<VerifiedRevisionPlan, ()>)
    ensures
        match res {
            Ok(plan) => {
                // Key-only fast path can NEVER mutate room code hash.
                &&& (keys_only ==> plan.code_hash == current_code_hash)
                // Whenever other members have joined and code changes, activation is strictly
                // delayed by at least `policy.min_notice_secs` so contributors can withdraw data.
                &&& (non_creator_members > 0 && !keys_only ==>
                    plan.activate_at as int - now_secs as int >= policy.min_notice_secs as int)
                // Solo creator grace allows 0-second activation only when nobody else joined.
                &&& (non_creator_members == 0 && policy.allow_zero_when_solo ==>
                    plan.activate_at == now_secs)
            }
            Err(()) => true,
        },
{
    if keys_only && current_code_hash != proposed_code_hash {
        return Err(());
    }
    let effective_code = if keys_only { current_code_hash } else { proposed_code_hash };
    let wait: u64 = if keys_only && policy.allow_zero_keys_only {
        0
    } else if non_creator_members == 0 && policy.allow_zero_when_solo {
        0
    } else {
        policy.min_notice_secs
    };
    if now_secs > u64::MAX - wait {
        return Err(());
    }
    Ok(VerifiedRevisionPlan {
        activate_at: now_secs + wait,
        code_hash: effective_code,
        requires_notice: wait > 0,
    })
}

pub fn upgrade_governance_policy(
    current: VerifiedGovernancePolicy,
    proposed: VerifiedGovernancePolicy,
) -> (res: Result<VerifiedGovernancePolicy, ()>)
    ensures
        match res {
            Ok(next) => {
                current.ratchet_only ==> {
                    &&& next.ratchet_only
                    &&& next.min_notice_secs >= current.min_notice_secs
                    &&& (!current.allow_zero_when_solo ==> !next.allow_zero_when_solo)
                }
            }
            Err(()) => true,
        },
{
    if current.ratchet_only {
        if !proposed.ratchet_only || proposed.min_notice_secs < current.min_notice_secs {
            return Err(());
        }
        if !current.allow_zero_when_solo && proposed.allow_zero_when_solo {
            return Err(());
        }
    }
    Ok(proposed)
}

// ============================================================================
// 4. Finite-Channel Egress Bit-Bound Guard
// ============================================================================

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct VerifiedEgressGuard {
    pub vocab_size: u64,
    pub bits_per_symbol: u64,
    pub max_emissions: u64,
    pub max_total_bits: u64,
    pub emitted_count: u64,
    pub emitted_bits: u64,
}

impl VerifiedEgressGuard {
    pub open spec fn wf(&self) -> bool {
        &&& self.vocab_size >= 1
        &&& self.emitted_count <= self.max_emissions
        &&& self.emitted_bits <= self.max_total_bits
        &&& self.emitted_bits as nat == (self.emitted_count as nat) * (self.bits_per_symbol as nat)
    }

    pub fn new(
        vocab_size: u64,
        bits_per_symbol: u64,
        max_emissions: u64,
        max_total_bits: u64,
    ) -> (res: Result<Self, ()>)
        ensures
            match res {
                Ok(g) => g.wf() && g.emitted_count == 0 && g.emitted_bits == 0,
                Err(()) => vocab_size == 0,
            },
    {
        if vocab_size == 0 {
            return Err(());
        }
        Ok(VerifiedEgressGuard {
            vocab_size,
            bits_per_symbol,
            max_emissions,
            max_total_bits,
            emitted_count: 0,
            emitted_bits: 0,
        })
    }

    pub fn emit_symbol(&mut self, symbol_index: u64) -> (allowed: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            allowed ==> {
                &&& symbol_index < final(self).vocab_size
                &&& final(self).emitted_count == old(self).emitted_count + 1
                &&& final(self).emitted_bits == old(self).emitted_bits + final(self).bits_per_symbol
                &&& final(self).emitted_bits <= final(self).max_total_bits
            },
            !allowed ==> *final(self) == *old(self),
    {
        if symbol_index >= self.vocab_size {
            return false;
        }
        if self.emitted_count >= self.max_emissions {
            return false;
        }
        if self.bits_per_symbol > self.max_total_bits - self.emitted_bits {
            return false;
        }
        let next_count = self.emitted_count + 1;
        let next_bits = self.emitted_bits + self.bits_per_symbol;
        let ghost c: nat = self.emitted_count as nat;
        let ghost b: nat = self.bits_per_symbol as nat;
        let ghost nc: nat = next_count as nat;
        proof {
            assert(nc == c + 1);
            assert(nc * b == c * b + b) by (nonlinear_arith)
                requires
                    nc == c + 1;
        }
        self.emitted_count = next_count;
        self.emitted_bits = next_bits;
        true
    }
}

} // verus!
