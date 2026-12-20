use super::store::Record;
use super::{PoolContribution, PoolError, PoolEvent, PoolExt, PoolStore, PoolTarget};
use muniment::Backend;
use p2panda_core::{Operation, cbor::encode_cbor};
use std::collections::{BTreeMap, BTreeSet};
use stickleback::{CausalEntry, causal_projection};

#[derive(Clone, Debug)]
pub struct PoolView {
    pub pool: [u8; 32],
    pub revision: [u8; 32],
    pub pending: bool,
    pub(crate) contributions: BTreeMap<([u8; 32], [u8; 32]), PoolContribution>,
    pub(crate) targets: BTreeMap<[u8; 32], PoolTarget>,
}

#[derive(Clone, Debug)]
pub struct PoolAuthorization {
    pub revision: [u8; 32],
    pub service_key: [u8; 32],
    pub recipient_key: [u8; 32],
    pub max_sessions: usize,
    pub max_bytes: u64,
    pub bytes_per_second: u64,
    pub expires_at_ms: u64,
}

#[cfg(feature = "relay-pool-native")]
impl PoolAuthorization {
    pub fn relay_grant(
        &self,
        now_ms: u64,
        availability_deadline: tokio::time::Instant,
    ) -> Result<murm_relay::RelayGrant, PoolError> {
        let remaining = self
            .expires_at_ms
            .checked_sub(now_ms)
            .filter(|remaining| *remaining > 0)
            .ok_or(PoolError::Unauthorized)?;
        let expires = tokio::time::Instant::now()
            .checked_add(std::time::Duration::from_millis(remaining))
            .ok_or(PoolError::Invalid)?
            .min(availability_deadline);
        if expires <= tokio::time::Instant::now() {
            return Err(PoolError::Unauthorized);
        }
        Ok(murm_relay::RelayGrant {
            revision: self.revision,
            max_sessions: self.max_sessions,
            max_bytes: self.max_bytes,
            bytes_per_second: self.bytes_per_second,
            expires,
        })
    }
}

impl PoolView {
    pub(crate) async fn project<B: Backend + Clone>(
        store: &PoolStore<B>,
        ops: &[Operation<PoolExt>],
        records: Vec<(Record, [u8; 32])>,
        now_ms: u64,
    ) -> Result<Self, PoolError> {
        let entries: Vec<_> = ops
            .iter()
            .map(|op| CausalEntry::from_operation(op, 0u64, op.header.extensions.parents.clone()))
            .collect();
        let causal = causal_projection(&entries).map_err(|_| PoolError::Invalid)?;
        let mut contributions = BTreeMap::new();
        let mut retired = BTreeSet::new();
        let mut targets = BTreeMap::new();
        let mut conflicting_targets = BTreeSet::new();
        for index in causal.order {
            let (record, owner) = &records[index];
            match &record.event {
                PoolEvent::Contribute(c) => {
                    if store.permitted(*owner, "contribute", now_ms).await.is_ok()
                        && c.not_before_ms <= now_ms
                        && now_ms < c.expires_at_ms
                    {
                        contributions.insert((*owner, c.device), c.clone());
                    }
                }
                PoolEvent::Withdraw { device } => {
                    retired.insert((*owner, *device));
                }
                PoolEvent::RegisterTarget(target) => {
                    if store.permitted(*owner, "manage", now_ms).await.is_ok() {
                        if targets.get(&target.id).is_some_and(|old| old != target) {
                            conflicting_targets.insert(target.id);
                        }
                        targets.insert(target.id, target.clone());
                    }
                }
            }
        }
        contributions.retain(|id, _| !retired.contains(id));
        targets.retain(|id, _| !conflicting_targets.contains(id));
        let snapshot = store
            .moot
            .snapshot()
            .await
            .map_err(|_| PoolError::Storage)?;
        let delegation_ops = store
            .moot
            .delegation_store()
            .operations()
            .await
            .map_err(|_| PoolError::Storage)?;
        let mut hashes: Vec<_> = ops
            .iter()
            .map(|op| *op.hash.as_bytes())
            .chain(delegation_ops.iter().map(|op| *op.hash.as_bytes()))
            .collect();
        hashes.sort();
        let revision_bytes = encode_cbor(&(
            store.config.revision,
            snapshot.governance.revision,
            snapshot.membership.auth_heads,
            hashes,
        ))
        .map_err(|_| PoolError::Invalid)?;
        let revision = proofs::Digest::blake3(&revision_bytes)
            .as_32()
            .map_err(|_| PoolError::Invalid)?;
        Ok(Self {
            pool: store.config.pool,
            revision,
            pending: !causal.pending.is_empty(),
            contributions,
            targets,
        })
    }

    pub fn contribution(&self, device: [u8; 32]) -> Option<&PoolContribution> {
        if self.pending {
            return None;
        }
        let mut matching = self
            .contributions
            .iter()
            .filter(|((_, id), _)| *id == device)
            .map(|(_, c)| c);
        let first = matching.next()?;
        matching.next().is_none().then_some(first)
    }
}

impl<B: Backend + Clone> PoolStore<B> {
    pub async fn authorize(
        &self,
        requester: [u8; 32],
        device: [u8; 32],
        target: [u8; 32],
        now_ms: u64,
    ) -> Result<PoolAuthorization, PoolError> {
        self.permitted(requester, "use", now_ms).await?;
        let view = self.view(now_ms).await?;
        let contribution = view.contribution(device).ok_or(PoolError::Unauthorized)?;
        let target = view.targets.get(&target).ok_or(PoolError::Unauthorized)?;
        Ok(PoolAuthorization {
            revision: view.revision,
            service_key: contribution.service_key,
            recipient_key: target.recipient_key,
            max_sessions: contribution.max_sessions as usize,
            max_bytes: contribution.max_bytes.min(target.max_bytes),
            bytes_per_second: contribution.bytes_per_second,
            expires_at_ms: contribution
                .expires_at_ms
                .min(self.config.authority_expires_at_ms)
                .min(now_ms.saturating_add(self.config.max_authority_age_ms)),
        })
    }
}
