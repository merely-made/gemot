//! A missing presentation is not a vote or a membership change (D16).
//! Use a separate prefix outside the replication store. Only the normal
//! ingress path may move these into the membership log.
use super::*;
use crate::moot::directory::waiting;

pub(super) const WAIT: &str = "membership-awaiting-documents";
const PREFIX: &str = "membership-wait/v1/";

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
        Ok(waiting::hold(self.store.backend(), PREFIX, op).await?)
    }

    pub(crate) async fn reconsider(&self) -> Result<(), MootGroupStoreError> {
        if self.directory.is_none() {
            return Ok(());
        }
        let backend = self.store.backend();
        let held = waiting::pending(backend, PREFIX).await?;
        if held.is_empty() {
            return Ok(());
        }
        let processor = self.processor().await?;
        for key in held {
            let Some(op) = waiting::load(backend, &key).await? else { continue };
            match processor.process(&op).await {
                Err(ProcessError::Rejected(reason)) if reason.code == WAIT => continue,
                Err(ProcessError::MissingPredecessor { .. }) => continue,
                Err(ProcessError::Store(error)) => return Err(error.into()),
                // Duplicate, accepted, or positively refused.
                _ => {}
            }
            backend.delete(&key).await?;
        }
        Ok(())
    }
}
