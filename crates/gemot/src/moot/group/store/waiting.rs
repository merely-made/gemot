//! A missing presentation is not a vote or a membership change (D16).
//! Use a separate prefix outside the replication store. Only the normal
//! ingress path may move these into the membership log.
use super::*;
use p2panda_core::cbor::{decode_cbor_strict, encode_cbor};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) const WAIT: &str = "membership-awaiting-documents";
const PREFIX: &str = "membership-wait/v1/";
const RETAIN: u64 = 30 * 24 * 60 * 60;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

impl<B: Backend + Clone> MootGroupStore<B> {
    pub(super) async fn processor(&self)
        -> Result<OperationProcessor<B, MootGroupExt, MembershipPolicy>, MootGroupStoreError>
    {
        let writers = match &self.directory {
            Some(directory) => Some(directory.snapshot().await?),
            None => None,
        };
        Ok(OperationProcessor::new(
            self.store.clone(), MembershipPolicy { moot_id: self.moot_id, writers },
        ))
    }

    pub(super) async fn hold(&self, op: &Operation<MootGroupExt>) -> Result<(), MootGroupStoreError> {
        let backend = self.store.backend();
        let key = format!("{PREFIX}{:010}/{}", op.header.seq_num, op.hash);
        // Replays must not postpone the deadline.
        if backend.get(&key).await?.is_none() {
            let record = (now(), operation_record(op, true));
            let bytes = encode_cbor(&record).map_err(|e| MootGroupStoreError::Drop(e.to_string()))?;
            backend.put(&key, &bytes).await?;
        }
        Ok(())
    }

    pub(crate) async fn reconsider(&self) -> Result<(), MootGroupStoreError> {
        if self.directory.is_none() {
            return Ok(());
        }
        let backend = self.store.backend();
        let mut keys = backend.list(PREFIX).await?;
        if keys.is_empty() {
            return Ok(());
        }
        keys.sort();
        let processor = self.processor().await?;
        let clock = now();
        for key in keys {
            let Some(bytes) = backend.get(&key).await? else { continue };
            let (then, record): (u64, DropRecord) = decode_cbor_strict(bytes.as_slice())
                .map_err(|e| MootGroupStoreError::Drop(e.to_string()))?;
            if clock.saturating_sub(then) < RETAIN
                && let Some(op) = decode_operation_record::<MootGroupExt>(&record)
                    .map_err(|e| MootGroupStoreError::Drop(e.to_string()))?
            {
                match processor.process(&op).await {
                    Err(ProcessError::Rejected(reason)) if reason.code == WAIT => continue,
                    Err(ProcessError::MissingPredecessor { .. }) => continue,
                    Err(ProcessError::Store(error)) => return Err(error.into()),
                    // Duplicate, accepted, or positively refused.
                    _ => {}
                }
            }
            backend.delete(&key).await?;
        }
        Ok(())
    }
}
