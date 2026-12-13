// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Muniment-backed constitution operation store.

use std::collections::BTreeMap;
use std::path::Path;

use identity::Ed25519Keypair;
use muniment::{Backend, MemoryBackend, RedbBackend, StoreError};
use p2panda_core::{Operation, Topic, VerifyingKey};
use p2panda_store::topics::TopicStore;
use proofs::Digest;
use stickleback::{
    Admission, MunimentStore, OperationPolicy, OperationProcessor, ProcessError, Reject,
    SigningRefusal, StoreTarget, WriterKey,
};

use super::event::CapabilityGrant;
use super::wire::{ConstitutionExt, from_operation, to_operation_by, verify};
use super::{
    Constitution, ConstitutionError, ConstitutionEvent, ConstitutionRules, GovernedAction,
    authorize_governed,
};

const LOG_ID: u64 = 0;

/// Constitution store or governance rejection.
#[derive(Debug, thiserror::Error)]
pub enum ConstitutionStoreError {
    /// Shared backend failure.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Shared processor rejection.
    #[error(transparent)]
    Process(#[from] ProcessError),
    /// Signed event was malformed or invalid under the current fold.
    #[error(transparent)]
    Constitution(#[from] ConstitutionError),
    /// The Moot has not accepted genesis.
    #[error("constitution is not founded")]
    NotFounded,
    /// More than one independently valid founder genesis is present.
    #[error("constitution store contains conflicting founder genesis operations")]
    ConflictingFounders,
    /// A narrow issuance cannot repurpose a grant in another scope.
    #[error("capability grant id already names a different subject or scope")]
    GrantIdConflict,
    /// An empty scope or reversed availability window cannot be issued.
    #[error("invalid capability grant scope or time window")]
    InvalidGrant,
    /// The reviewed subject has no direct grant on that exact path.
    #[error("the reviewed capability grant is already absent")]
    GrantAbsent,
    /// The author's key did not sign.
    #[error(transparent)]
    Signing(#[from] SigningRefusal),
}

#[derive(Clone, Copy)]
struct ConstitutionPolicy {
    moot_id: [u8; 32],
    founder: [u8; 32],
}

impl OperationPolicy<ConstitutionExt> for ConstitutionPolicy {
    type LogId = u64;

    fn admit(
        &self,
        operation: &Operation<ConstitutionExt>,
    ) -> Result<Admission<Self::LogId>, Reject> {
        if operation.header.extensions.moot_id != self.moot_id {
            return Err(Reject::new(
                "wrong-moot",
                "constitution operation addresses another moot",
            ));
        }
        let event = from_operation(operation).map_err(|_| {
            Reject::new(
                "invalid-constitution-event",
                "operation body is not a constitution event",
            )
        })?;
        if !event.rules_are_bound() {
            return Err(Reject::new(
                "invalid-rules-digest",
                "constitution rules do not match their digest",
            ));
        }
        let author = *operation.header.verifying_key.as_bytes();
        match event {
            ConstitutionEvent::Genesis {
                moot_id, founder, ..
            } if moot_id == self.moot_id && founder == self.founder && author == self.founder => {}
            // Amendment authority is evaluated against the prior accepted
            // constitution in `accept`. The processor must retain individual
            // quorum signatures before their threshold is met.
            ConstitutionEvent::Amended { .. } => {}
            ConstitutionEvent::Genesis { .. } => {
                return Err(Reject::new(
                    "wrong-founder",
                    "genesis does not bind the Moot founder",
                ));
            }
        }
        Ok(Admission::keep(StoreTarget::new(
            Topic::from(self.moot_id),
            LOG_ID,
        )))
    }
}

/// One Moot's constitution log over a shared backend.
#[derive(Clone)]
pub struct ConstitutionStore<B> {
    moot_id: [u8; 32],
    founder: [u8; 32],
    store: MunimentStore<B, ConstitutionExt>,
}

/// Durable redb constitution store.
pub type ConstitutionFileStore = ConstitutionStore<RedbBackend>;

impl ConstitutionStore<MemoryBackend> {
    /// Create an ephemeral store rooted in the Moot declaration's founder.
    pub fn in_memory(moot_id: [u8; 32], founder: [u8; 32]) -> Self {
        Self {
            moot_id,
            founder,
            store: MunimentStore::new(MemoryBackend::new()),
        }
    }
}

impl ConstitutionStore<RedbBackend> {
    /// Open durable constitutional state for one declared Moot.
    pub fn open(
        path: impl AsRef<Path>,
        moot_id: [u8; 32],
        founder: [u8; 32],
    ) -> Result<Self, ConstitutionStoreError> {
        Ok(Self {
            moot_id,
            founder,
            store: MunimentStore::new(RedbBackend::open(path)?),
        })
    }

    /// Open durable constitutional state by discovering the founder from the
    /// retained, signed genesis operation.
    ///
    /// This is the restart path for consumers which retain only the Moot id.
    /// The discovered key is accepted only when the genesis operation verifies,
    /// addresses `moot_id`, names the same founder as its signer, and is the
    /// sole valid founder claim in the retained topic.
    pub async fn open_existing(
        path: impl AsRef<Path>,
        moot_id: [u8; 32],
    ) -> Result<Self, ConstitutionStoreError> {
        if !path.as_ref().is_file() {
            return Err(ConstitutionStoreError::NotFounded);
        }
        let store = MunimentStore::new(RedbBackend::open(path)?);
        let probe = Self {
            moot_id,
            founder: [0; 32],
            store,
        };
        let mut founders = std::collections::BTreeSet::new();
        for operation in probe.operations().await? {
            if !verify(&operation) || operation.header.extensions.moot_id != moot_id {
                continue;
            }
            let Ok(ConstitutionEvent::Genesis {
                moot_id: event_moot,
                founder,
                ..
            }) = from_operation(&operation)
            else {
                continue;
            };
            if event_moot == moot_id && operation.header.verifying_key.as_bytes() == &founder {
                founders.insert(founder);
            }
        }
        let founder = match founders.len() {
            0 => return Err(ConstitutionStoreError::NotFounded),
            1 => *founders
                .first()
                .expect("a one-element founder set has a first element"),
            _ => return Err(ConstitutionStoreError::ConflictingFounders),
        };
        let service = Self { founder, ..probe };
        if service.constitution().await?.is_none() {
            return Err(ConstitutionStoreError::NotFounded);
        }
        Ok(service)
    }
}

impl<B: Backend + Clone> ConstitutionStore<B> {
    pub(crate) fn moot_id(&self) -> [u8; 32] {
        self.moot_id
    }

    pub(crate) fn founder(&self) -> [u8; 32] {
        self.founder
    }

    /// Shared space sync store surface.
    pub fn sync_store(&self) -> MunimentStore<B, ConstitutionExt> {
        self.store.clone()
    }

    /// Admit a signed operation after governance preflight.
    pub async fn accept(
        &self,
        operation: &Operation<ConstitutionExt>,
    ) -> Result<bool, ConstitutionStoreError> {
        if self.store.has_operation(&operation.hash).await? {
            return Ok(false);
        }
        let event = from_operation(operation).map_err(|_| ConstitutionError::Malformed)?;
        let current = self.constitution().await?;
        match (&current, &event) {
            (None, ConstitutionEvent::Genesis { .. }) => {}
            (None, ConstitutionEvent::Amended { .. }) => {
                return Err(ConstitutionStoreError::NotFounded);
            }
            (Some(_), ConstitutionEvent::Genesis { .. }) => {
                return Err(ConstitutionError::AlreadyFounded.into());
            }
            (Some(state), ConstitutionEvent::Amended { previous, .. }) => {
                if *previous != state.revision {
                    return Err(ConstitutionError::StaleRevision.into());
                }
                let actor = *operation.header.verifying_key.as_bytes();
                if !authorize_governed(GovernedAction::AmendConstitution, actor, state) {
                    return Err(ConstitutionError::Unauthorized.into());
                }
            }
        }
        let processor = OperationProcessor::new(
            self.store.clone(),
            ConstitutionPolicy {
                moot_id: self.moot_id,
                founder: self.founder,
            },
        );
        Ok(processor.process(operation).await?.inserted())
    }

    /// Fold every retained operation into the accepted current law.
    pub async fn constitution(&self) -> Result<Option<Constitution>, ConstitutionStoreError> {
        let operations = self.operations().await?;
        Ok(Constitution::fold(
            self.moot_id,
            self.founder,
            operations.iter(),
        ))
    }

    /// Author genesis with the configured founder key.
    pub async fn author_genesis(
        &self,
        signing_seed: [u8; 32],
        parent_constitution: Option<Digest>,
        divergence_point: Option<Digest>,
        rules: ConstitutionRules,
        at_ms: u64,
    ) -> Result<Operation<ConstitutionExt>, ConstitutionStoreError> {
        let founder = Ed25519Keypair::from_seed(signing_seed);
        self.author_genesis_as(
            &founder,
            parent_constitution,
            divergence_point,
            rules,
            at_ms,
        )
        .await
    }

    /// [`Self::author_genesis`], signed by `founder` wherever its key is held
    /// (dramatis persona document D92).
    pub async fn author_genesis_as(
        &self,
        founder: &dyn WriterKey,
        parent_constitution: Option<Digest>,
        divergence_point: Option<Digest>,
        rules: ConstitutionRules,
        at_ms: u64,
    ) -> Result<Operation<ConstitutionExt>, ConstitutionStoreError> {
        if self.constitution().await?.is_some() {
            return Err(ConstitutionError::AlreadyFounded.into());
        }
        if founder.public_key() != self.founder {
            return Err(ConstitutionError::Unauthorized.into());
        }
        let event = ConstitutionEvent::genesis(
            self.moot_id,
            self.founder,
            parent_constitution,
            divergence_point,
            rules,
            at_ms,
        );
        self.author_event(founder, &event).await
    }

    /// Author the next amendment under the prior accepted rule.
    pub async fn author_amendment(
        &self,
        signing_seed: [u8; 32],
        rules: ConstitutionRules,
        at_ms: u64,
    ) -> Result<Operation<ConstitutionExt>, ConstitutionStoreError> {
        let actor = Ed25519Keypair::from_seed(signing_seed);
        self.author_amendment_as(&actor, rules, at_ms).await
    }

    /// [`Self::author_amendment`], signed by `actor` wherever its key is held.
    pub async fn author_amendment_as(
        &self,
        actor: &dyn WriterKey,
        rules: ConstitutionRules,
        at_ms: u64,
    ) -> Result<Operation<ConstitutionExt>, ConstitutionStoreError> {
        let state = self
            .constitution()
            .await?
            .ok_or(ConstitutionStoreError::NotFounded)?;
        self.amend_from(actor, &state, rules, at_ms).await
    }

    /// Author exactly one grant change against an explicitly reviewed revision.
    /// `accept` checks the signed predecessor again after signing.
    pub(super) async fn issue_grant_as(
        &self,
        actor: &dyn WriterKey,
        expected: &Digest,
        grant: CapabilityGrant,
        at_ms: u64,
    ) -> Result<Operation<ConstitutionExt>, ConstitutionStoreError> {
        let state = self.reviewed_constitution(expected).await?;
        if grant.path_prefix.is_empty()
            || grant
                .expires_at_ms
                .is_some_and(|end| end < grant.not_before_ms)
        {
            return Err(ConstitutionStoreError::InvalidGrant);
        }
        if state
            .rules
            .capability_grants
            .get(&grant.id)
            .is_some_and(|existing| {
                existing.subject != grant.subject || existing.path_prefix != grant.path_prefix
            })
        {
            return Err(ConstitutionStoreError::GrantIdConflict);
        }
        let mut rules = state.rules.clone();
        rules.grant(grant);
        self.amend_from(actor, &state, rules, at_ms).await
    }

    /// Withdraw the direct grants for one exact subject and path, leaving
    /// unrelated and ancestor paths unchanged.
    pub(super) async fn withdraw_grants_as(
        &self,
        actor: &dyn WriterKey,
        expected: &Digest,
        subject: [u8; 32],
        path: &str,
        at_ms: u64,
    ) -> Result<Operation<ConstitutionExt>, ConstitutionStoreError> {
        let state = self.reviewed_constitution(expected).await?;
        let mut rules = state.rules.clone();
        rules
            .capability_grants
            .retain(|_, grant| grant.subject != subject || grant.path_prefix != path);
        if rules.capability_grants.len() == state.rules.capability_grants.len() {
            return Err(ConstitutionStoreError::GrantAbsent);
        }
        self.amend_from(actor, &state, rules, at_ms).await
    }

    async fn reviewed_constitution(
        &self,
        expected: &Digest,
    ) -> Result<Constitution, ConstitutionStoreError> {
        let state = self
            .constitution()
            .await?
            .ok_or(ConstitutionStoreError::NotFounded)?;
        if &state.revision != expected {
            return Err(ConstitutionError::StaleRevision.into());
        }
        Ok(state)
    }

    async fn amend_from(
        &self,
        actor: &dyn WriterKey,
        state: &Constitution,
        rules: ConstitutionRules,
        at_ms: u64,
    ) -> Result<Operation<ConstitutionExt>, ConstitutionStoreError> {
        if !authorize_governed(GovernedAction::AmendConstitution, actor.public_key(), state) {
            return Err(ConstitutionError::Unauthorized.into());
        }
        let event = ConstitutionEvent::amended(state.revision.clone(), rules, at_ms);
        self.author_event(actor, &event).await
    }

    async fn author_event(
        &self,
        signer: &dyn WriterKey,
        event: &ConstitutionEvent,
    ) -> Result<Operation<ConstitutionExt>, ConstitutionStoreError> {
        let author = VerifyingKey::from_bytes(&signer.public_key())
            .map_err(|_| SigningRefusal::InvalidWriter)?;
        let (seq_num, backlink) = match self.latest(&author).await? {
            Some(previous) => (previous.header.seq_num + 1, Some(*previous.hash.as_bytes())),
            None => (0, None),
        };
        let operation = to_operation_by(signer, self.moot_id, event, seq_num, backlink)?;
        self.accept(&operation).await?;
        Ok(operation)
    }

    async fn latest(
        &self,
        author: &VerifyingKey,
    ) -> Result<Option<Operation<ConstitutionExt>>, ConstitutionStoreError> {
        Ok(self.store.get_latest_entry(author, &LOG_ID).await?)
    }

    /// Retained accepted-operation corpus. Aggregate carriers use this to bind
    /// checkpoint authority evidence beside Moot object records.
    pub(crate) async fn operations(
        &self,
    ) -> Result<Vec<Operation<ConstitutionExt>>, ConstitutionStoreError> {
        let logs: BTreeMap<VerifyingKey, Vec<u64>> =
            self.store.resolve(&Topic::from(self.moot_id)).await?;
        let mut operations = Vec::new();
        for (author, log_ids) in logs {
            for log_id in log_ids {
                if let Some(entries) = self
                    .store
                    .get_log_entries(&author, &log_id, None, None)
                    .await?
                {
                    operations.extend(entries.into_iter().map(|(operation, _)| operation));
                }
            }
        }
        Ok(operations)
    }
}

#[cfg(test)]
#[path = "store_grant_tests.rs"]
mod grant_tests;

#[cfg(test)]
mod tests {
    use super::super::to_operation_seed;
    use super::*;
    use crate::moot::GovernedCheckpointAuthority;
    use identity::{IdentityProvider, InMemoryProvider};
    use stickleback::CheckpointAuthority;

    const MOOT: [u8; 32] = [0x63; 32];

    fn keypair(seed: u8) -> identity::Ed25519Keypair {
        InMemoryProvider::from_seed([seed; 32])
            .derive_keypair(b"constitution-store")
            .unwrap()
    }

    #[tokio::test]
    async fn founder_amends_and_two_stores_converge() {
        let founder = keypair(1);
        let founder_id = founder.public_key().to_bytes();
        let first = ConstitutionStore::in_memory(MOOT, founder_id);
        let genesis = first
            .author_genesis(
                founder.to_seed(),
                None,
                None,
                ConstitutionRules::founder_only(founder_id),
                1,
            )
            .await
            .unwrap();
        let mut next_rules = ConstitutionRules::founder_only(founder_id);
        next_rules.checkpoint_signers.insert([9; 32]);
        let amendment = first
            .author_amendment(founder.to_seed(), next_rules.clone(), 2)
            .await
            .unwrap();

        let second = ConstitutionStore::in_memory(MOOT, founder_id);
        second.accept(&genesis).await.unwrap();
        second.accept(&amendment).await.unwrap();
        let first_state = first.constitution().await.unwrap().unwrap();
        let second_state = second.constitution().await.unwrap().unwrap();
        assert_eq!(first_state, second_state);
        assert_eq!(first_state.rules, next_rules);

        let authority = GovernedCheckpointAuthority::from_state(&first_state);
        assert!(authority.permits_checkpoint([9; 32], &first_state.revision));
        assert!(!authority.permits_checkpoint([8; 32], &first_state.revision));
    }

    #[tokio::test]
    async fn durable_restart_discovers_founder_from_signed_genesis() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("constitution.redb");
        let founder = keypair(7);
        let founder_id = founder.public_key().to_bytes();
        let first = ConstitutionStore::open(&path, MOOT, founder_id).unwrap();
        first
            .author_genesis(
                founder.to_seed(),
                None,
                None,
                ConstitutionRules::founder_only(founder_id),
                1,
            )
            .await
            .unwrap();
        drop(first);

        let reopened = ConstitutionStore::open_existing(&path, MOOT).await.unwrap();
        assert_eq!(reopened.founder(), founder_id);
        assert_eq!(
            reopened.constitution().await.unwrap().unwrap().founder,
            founder_id
        );
    }

    #[tokio::test]
    async fn non_founder_amendment_is_rejected_before_mutation() {
        let founder = keypair(1);
        let intruder = keypair(2);
        let founder_id = founder.public_key().to_bytes();
        let store = ConstitutionStore::in_memory(MOOT, founder_id);
        store
            .author_genesis(
                founder.to_seed(),
                None,
                None,
                ConstitutionRules::founder_only(founder_id),
                1,
            )
            .await
            .unwrap();
        let state = store.constitution().await.unwrap().unwrap();
        let event = ConstitutionEvent::amended(
            state.revision.clone(),
            ConstitutionRules::founder_only(founder_id),
            2,
        );
        let operation = to_operation_seed(intruder.to_seed(), MOOT, &event, 0, None);
        assert!(store.accept(&operation).await.is_err());
        assert_eq!(store.constitution().await.unwrap().unwrap(), state);
    }
}
