use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ChainRoot(pub [u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CommitmentId(pub [u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Scope(pub String);

pub const BASIS_POINTS: u32 = 10_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StandingEvent {
    CommitmentMade {
        by: ChainRoot,
        commitment: CommitmentId,
        scope: Scope,
        cadence_ms: u64,
        duration_ms: Option<u64>,
        at_ms: u64,
    },
    Heartbeat {
        by: ChainRoot,
        commitment: CommitmentId,
        at_ms: u64,
    },
    CommitmentFulfilled {
        by: ChainRoot,
        commitment: CommitmentId,
        at_ms: u64,
    },
    CleanHandoff {
        from: ChainRoot,
        to: ChainRoot,
        commitment: CommitmentId,
        at_ms: u64,
    },
    Vouch {
        voucher: ChainRoot,
        newcomer: ChainRoot,
        fraction_bp: u16,
        at_ms: u64,
    },
    GovernanceParticipation { by: ChainRoot, at_ms: u64 },
    Pardon {
        by: ChainRoot,
        target: ChainRoot,
        weight: u64,
        at_ms: u64,
    },
    Censure {
        by: ChainRoot,
        target: ChainRoot,
        weight: u64,
        at_ms: u64,
    },
}

impl StandingEvent {
    pub fn author(&self) -> ChainRoot {
        match self {
            StandingEvent::CommitmentMade { by, .. }
            | StandingEvent::Heartbeat { by, .. }
            | StandingEvent::CommitmentFulfilled { by, .. }
            | StandingEvent::GovernanceParticipation { by, .. }
            | StandingEvent::Pardon { by, .. }
            | StandingEvent::Censure { by, .. } => *by,
            StandingEvent::CleanHandoff { from, .. } => *from,
            StandingEvent::Vouch { voucher, .. } => *voucher,
        }
    }

    pub fn at_ms(&self) -> u64 {
        match self {
            StandingEvent::CommitmentMade { at_ms, .. }
            | StandingEvent::Heartbeat { at_ms, .. }
            | StandingEvent::CommitmentFulfilled { at_ms, .. }
            | StandingEvent::CleanHandoff { at_ms, .. }
            | StandingEvent::Vouch { at_ms, .. }
            | StandingEvent::GovernanceParticipation { at_ms, .. }
            | StandingEvent::Pardon { at_ms, .. }
            | StandingEvent::Censure { at_ms, .. } => *at_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_ms_reads_every_variant() {
        let root = ChainRoot([1; 32]);
        let cid = CommitmentId([2; 32]);
        let events = [
            StandingEvent::CommitmentMade {
                by: root,
                commitment: cid,
                scope: Scope("a/b".into()),
                cadence_ms: 100,
                duration_ms: None,
                at_ms: 1,
            },
            StandingEvent::Heartbeat {
                by: root,
                commitment: cid,
                at_ms: 2,
            },
            StandingEvent::CommitmentFulfilled {
                by: root,
                commitment: cid,
                at_ms: 3,
            },
            StandingEvent::CleanHandoff {
                from: root,
                to: ChainRoot([9; 32]),
                commitment: cid,
                at_ms: 4,
            },
            StandingEvent::Vouch {
                voucher: root,
                newcomer: ChainRoot([9; 32]),
                fraction_bp: 5_000,
                at_ms: 5,
            },
            StandingEvent::GovernanceParticipation { by: root, at_ms: 6 },
            StandingEvent::Pardon {
                by: ChainRoot([50; 32]),
                target: root,
                weight: 10,
                at_ms: 7,
            },
            StandingEvent::Censure {
                by: ChainRoot([50; 32]),
                target: root,
                weight: 10,
                at_ms: 8,
            },
        ];
        let stamps: Vec<u64> = events.iter().map(StandingEvent::at_ms).collect();
        assert_eq!(stamps, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    }
}
