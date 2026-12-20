use std::collections::HashMap;

use crate::event::{BASIS_POINTS, ChainRoot, CommitmentId, StandingEvent};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandingConfig {
    pub fulfil_reward: i64,
    pub lapse_penalty: i64,
    pub governance_reward: i64,
    pub depreciation_bp: u16,
    pub vouch_loopback_bp: u16,
}

impl Default for StandingConfig {
    fn default() -> Self {
        Self {
            fulfil_reward: 10,
            lapse_penalty: 20,
            governance_reward: 1,
            depreciation_bp: 5_000,
            vouch_loopback_bp: 5_000,
        }
    }
}

#[derive(Clone, Debug)]
struct Commitment {
    owner: ChainRoot,
    cadence_ms: u64,
    last_alive_ms: u64,
    closed: bool,
}

impl Commitment {
    fn is_lapsed(&self, now_ms: u64) -> bool {
        !self.closed && now_ms.saturating_sub(self.last_alive_ms) > self.cadence_ms
    }
}

#[derive(Clone, Debug)]
pub struct Ledger {
    config: StandingConfig,
    commitments: HashMap<CommitmentId, Commitment>,
    accruals: HashMap<ChainRoot, i64>,
    vouchers_of: HashMap<ChainRoot, Vec<ChainRoot>>,
}

impl Ledger {
    pub fn new(config: StandingConfig) -> Self {
        Self {
            config,
            commitments: HashMap::new(),
            accruals: HashMap::new(),
            vouchers_of: HashMap::new(),
        }
    }

    pub fn config(&self) -> &StandingConfig {
        &self.config
    }

    pub fn from_events(config: StandingConfig, events: &[StandingEvent]) -> Self {
        let mut ledger = Self::new(config);
        for event in events {
            ledger.apply(event);
        }
        ledger
    }

    fn open_owned_by(
        &mut self,
        commitment: &CommitmentId,
        who: &ChainRoot,
    ) -> Option<&mut Commitment> {
        self.commitments
            .get_mut(commitment)
            .filter(|c| !c.closed && c.owner == *who)
    }

    pub fn apply(&mut self, event: &StandingEvent) {
        match event {
            StandingEvent::CommitmentMade {
                by,
                commitment,
                cadence_ms,
                at_ms,
                ..
            } => {
                self.commitments.entry(*commitment).or_insert(Commitment {
                    owner: *by,
                    cadence_ms: *cadence_ms,
                    last_alive_ms: *at_ms,
                    closed: false,
                });
            }
            StandingEvent::Heartbeat {
                by,
                commitment,
                at_ms,
            } => {
                if let Some(c) = self.open_owned_by(commitment, by) {
                    if *at_ms > c.last_alive_ms {
                        c.last_alive_ms = *at_ms;
                    }
                }
            }
            StandingEvent::CommitmentFulfilled { by, commitment, .. } => {
                let fulfilled = match self.open_owned_by(commitment, by) {
                    Some(c) => {
                        c.closed = true;
                        true
                    }
                    None => false,
                };
                if fulfilled {
                    *self.accruals.entry(*by).or_default() += self.config.fulfil_reward;
                }
            }
            StandingEvent::CleanHandoff {
                from,
                to,
                commitment,
                at_ms,
            } => {
                if let Some(c) = self.open_owned_by(commitment, from) {
                    c.owner = *to;
                    c.last_alive_ms = *at_ms;
                }
            }
            StandingEvent::Vouch {
                voucher,
                newcomer,
                fraction_bp,
                ..
            } => {
                let vouchers = self.vouchers_of.entry(*newcomer).or_default();
                if !vouchers.contains(voucher) {
                    vouchers.push(*voucher);
                }
                let lent = self.accruals.get(voucher).copied().unwrap_or(0).max(0)
                    * (*fraction_bp as i64)
                    / (BASIS_POINTS as i64);
                if lent != 0 {
                    *self.accruals.entry(*newcomer).or_default() += lent;
                }
            }
            StandingEvent::GovernanceParticipation { by, .. } => {
                *self.accruals.entry(*by).or_default() += self.config.governance_reward;
            }
            StandingEvent::Pardon {
                by, target, weight, ..
            } => {
                if by != target {
                    *self.accruals.entry(*target).or_default() += *weight as i64;
                }
            }
            StandingEvent::Censure {
                by, target, weight, ..
            } => {
                if by != target {
                    *self.accruals.entry(*target).or_default() -= *weight as i64;
                    let loopback = *weight as i64 * (self.config.vouch_loopback_bp as i64)
                        / (BASIS_POINTS as i64);
                    if loopback != 0 {
                        let vouchers = self.vouchers_of.get(target).cloned().unwrap_or_default();
                        for voucher in vouchers {
                            *self.accruals.entry(voucher).or_default() -= loopback;
                        }
                    }
                }
            }
        }
    }

    pub fn lapsed(&self, now_ms: u64) -> Vec<(CommitmentId, ChainRoot)> {
        self.commitments
            .iter()
            .filter(|(_, c)| c.is_lapsed(now_ms))
            .map(|(id, c)| (*id, c.owner))
            .collect()
    }

    pub fn scores(&self, now_ms: u64) -> HashMap<ChainRoot, i64> {
        let mut scores = self.accruals.clone();
        for (_, owner) in self.lapsed(now_ms) {
            *scores.entry(owner).or_default() -= self.config.lapse_penalty;
        }
        scores
    }

    pub fn score(&self, chain_root: &ChainRoot, now_ms: u64) -> i64 {
        let accrued = self.accruals.get(chain_root).copied().unwrap_or(0);
        let lapses = self
            .commitments
            .values()
            .filter(|c| c.owner == *chain_root && c.is_lapsed(now_ms))
            .count() as i64;
        accrued - lapses * self.config.lapse_penalty
    }
}

#[cfg(test)]
#[path = "ledger/tests.rs"]
mod tests;
