use gemot::moot::{Moot, MootId, MootRetentionSettings};
use muniment::{Backend, StoreError};
use stickleback::DropExportProfile;

use super::{ReaderLimits, ReaderTrust, VerifiedPublication, verify_reader_evidence};
use crate::publication::PublicationError;
pub use crate::remembered::ReaderObservation;
use crate::remembered::{Authority, EvidenceScope, Remembered, RememberedError};

#[derive(Debug)]
pub enum ReaderHistoryError {
    Storage(StoreError),
    Verification(PublicationError),
    InvalidState(String),
    Capacity,
    ClockRollback,
    ConcurrentChange,
}

impl std::fmt::Display for ReaderHistoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage(e) => e.fmt(f),
            Self::Verification(e) => e.fmt(f),
            Self::InvalidState(e) => write!(f, "Invalid remembered reader authority: {e}"),
            Self::Capacity => f.write_str("Reader authority history exceeds capacity"),
            Self::ClockRollback => {
                f.write_str("Reader evaluation time precedes remembered observation")
            },
            Self::ConcurrentChange => {
                f.write_str("Reader authority changed; retry with remembered state")
            },
        }
    }
}
impl std::error::Error for ReaderHistoryError {}
impl From<StoreError> for ReaderHistoryError {
    fn from(e: StoreError) -> Self {
        Self::Storage(e)
    }
}
impl From<PublicationError> for ReaderHistoryError {
    fn from(e: PublicationError) -> Self {
        Self::Verification(e)
    }
}
impl From<gemot::moot::MootError> for ReaderHistoryError {
    fn from(e: gemot::moot::MootError) -> Self {
        PublicationError::from(e).into()
    }
}

impl From<RememberedError<PublicationError>> for ReaderHistoryError {
    fn from(e: RememberedError<PublicationError>) -> Self {
        match e {
            RememberedError::Storage(e) => Self::Storage(e),
            RememberedError::Authority(e) => Self::Verification(e),
            RememberedError::InvalidState(e) => Self::InvalidState(e),
            RememberedError::Capacity => Self::Capacity,
            RememberedError::ClockRollback => Self::ClockRollback,
            RememberedError::ConcurrentChange => Self::ConcurrentChange,
        }
    }
}

struct GemotAuthority {
    trust: ReaderTrust,
    retention: MootRetentionSettings,
    limits: ReaderLimits,
}

impl Authority for GemotAuthority {
    type Anchor = ReaderTrust;
    type Error = PublicationError;
    const NAMESPACE: &'static str = "site-reader/v1";
    const EVIDENCE_NAME: &'static str = "history.drop";

    fn anchor(&self) -> &ReaderTrust {
        &self.trust
    }

    fn max_evidence_bytes(&self) -> usize {
        self.limits.max_history_bytes
    }

    async fn merge(
        &self,
        remembered: Option<&[u8]>,
        supplied: &[u8],
    ) -> Result<Vec<u8>, PublicationError> {
        let moot = Moot::in_memory(
            MootId(self.trust.collection.moot_id),
            self.trust.founder,
            self.retention.clone(),
        );
        if let Some(remembered) = remembered {
            moot.import_plain_drop(remembered, self.limits.drop).await?;
        }
        moot.import_plain_drop(supplied, self.limits.drop).await?;
        let mut merged = Vec::new();
        moot.export_plain_drop(&mut merged, DropExportProfile::default(), self.limits.drop)
            .await?;
        Ok(merged)
    }
}

pub struct ReaderHistory<B> {
    store: Remembered<B, GemotAuthority>,
}

impl<B: Backend + Sync> ReaderHistory<B> {
    pub fn new(
        backend: B,
        trust: ReaderTrust,
        retention: MootRetentionSettings,
        limits: ReaderLimits,
    ) -> Self {
        let authority = GemotAuthority {
            trust,
            retention,
            limits,
        };
        Self {
            store: Remembered::new(backend, authority),
        }
    }

    pub async fn observe(
        &self,
        history: &[u8],
        at_ms: u64,
    ) -> Result<ReaderObservation, ReaderHistoryError> {
        Ok(self.store.observe(history, at_ms).await?.0)
    }

    pub async fn verify(
        &self,
        history: &[u8],
        snapshot: &[u8],
        at_ms: u64,
    ) -> Result<VerifiedPublication, ReaderHistoryError> {
        let (observation, merged) = self.store.observe(history, at_ms).await?;
        let authority = self.store.authority();
        let mut verified = verify_reader_evidence(
            &authority.trust,
            &merged,
            snapshot,
            authority.retention.clone(),
            at_ms,
            authority.limits,
        )
        .await?;
        if self.store.observation().await?.as_ref() != Some(&observation) {
            return Err(ReaderHistoryError::ConcurrentChange);
        }
        verified.scope = EvidenceScope::SuppliedAndRememberedHistory;
        Ok(verified)
    }
}
