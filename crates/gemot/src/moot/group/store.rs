use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use identity::{IdentityError, IdentityProvider};
use muniment::{Backend, MemoryBackend, RedbBackend, StoreError};
use p2panda_core::{Hash, Operation, SigningKey, Topic, VerifyingKey};
use p2panda_store::topics::TopicStore;
use stickleback::{
    Admission, MunimentStore, OperationPolicy, OperationProcessor, ProcessError, Reject,
    SigningRefusal, StoreTarget, decode_operation_record, operation_record,
};

use super::wire::{
    MembershipCommitment, MembershipCommitmentRequest, MootGroupExt, MootGroupWireError,
    admitted_change, from_operation, membership_identity_salt, sign_record,
};
use super::{
    MootGroup, MootGroupError, MootGroupOperation, MootGroupSnapshot, MootMembershipAction,
    MootMembershipRecord,
};
use stickleback::{DropRecord, Writer};
use super::super::directory::{DirectoryError, PlaceDirectory, PlaceWriters, Unlisted};
mod waiting;

const LOG_ID: u64 = 0;
const MAX_DEPENDENCIES: usize = 64;
const MAX_INITIAL_MEMBERS: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub enum MootGroupStoreError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Directory(#[from] DirectoryError),
    #[error(transparent)]
    Process(#[from] ProcessError),
    #[error(transparent)]
    Wire(#[from] MootGroupWireError),
    #[error(transparent)]
    Group(#[from] MootGroupError),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Signing(#[from] SigningRefusal),
    #[error(
        "membership evidence must be reviewed by the named manager at the exact group revision"
    )]
    InvalidRequest,
    #[error("membership drop evidence: {0}")]
    Drop(String),
}

struct MembershipPolicy {
    writers: Option<PlaceWriters>,
    moot_id: [u8; 32],
}

impl OperationPolicy<MootGroupExt> for MembershipPolicy {
    type LogId = u64;

    fn admit(&self, operation: &Operation<MootGroupExt>) -> Result<Admission<Self::LogId>, Reject> {
        let signed = p2panda_core::Header::<MootGroupExt>::decode(&operation.header.encode())
            .map_err(|error| Reject::new("membership-header", error.to_string()))?;
        if signed.extensions != operation.header.extensions || signed.hash() != operation.hash {
            return Err(Reject::new(
                "membership-header",
                "signed membership header mismatch",
            ));
        }
        if operation.header.extensions.moot_id != self.moot_id {
            return Err(Reject::new(
                "wrong-moot",
                "membership operation addresses another Moot",
            ));
        }
        let record = from_operation(operation)
            .map_err(|error| Reject::new("invalid-membership-record", error.to_string()))?;
        validate_record(&record)?;
        admitted_change(operation)
            .map_err(|error| Reject::new("invalid-membership-author", error.to_string()))?;
        if let Some(persona) = signed.extensions.persona {
            let writers = self.writers.as_ref().ok_or_else(|| {
                Reject::new("membership-no-directory", "no directory is attached to this store")
            })?;
            writers.author(persona, *signed.verifying_key.as_bytes()).map_err(|reason| {
                let code = if reason == Unlisted::Pending { waiting::WAIT } else { "membership-unlisted" };
                Reject::new(code, reason.to_string())
            })?;
        }
        Ok(Admission::keep(StoreTarget::new(
            Topic::from(self.moot_id),
            LOG_ID,
        )))
    }
}

fn validate_record(record: &MootMembershipRecord) -> Result<(), Reject> {
    if record.dependencies.len() > MAX_DEPENDENCIES {
        return Err(Reject::new(
            "membership-dependencies",
            "membership dependency frontier exceeds its bound",
        ));
    }
    let unique: BTreeSet<_> = record.dependencies.iter().copied().collect();
    if unique.len() != record.dependencies.len() {
        return Err(Reject::new(
            "membership-dependencies",
            "membership dependency frontier contains duplicates",
        ));
    }
    match &record.action {
        MootMembershipAction::Create { initial_members } => {
            if !record.dependencies.is_empty() {
                return Err(Reject::new(
                    "membership-create-dependencies",
                    "membership creation cannot depend on an existing group state",
                ));
            }
            if initial_members.len() > MAX_INITIAL_MEMBERS {
                return Err(Reject::new(
                    "membership-initial-members",
                    "initial membership exceeds its bound",
                ));
            }
        }
        _ if record.dependencies.is_empty() => {
            return Err(Reject::new(
                "membership-missing-dependency",
                "a membership change must name its observed auth frontier",
            ));
        }
        _ => {}
    }
    Ok(())
}

#[derive(Clone)]
pub struct MootGroupStore<B> {
    directory: Option<PlaceDirectory<B>>,
    moot_id: [u8; 32],
    store: MunimentStore<B, MootGroupExt>,
}

pub type MootGroupFileStore = MootGroupStore<RedbBackend>;

impl MootGroupStore<MemoryBackend> {
    pub fn in_memory(moot_id: [u8; 32]) -> Self {
        Self {
            moot_id,
            directory: None,
            store: MunimentStore::new(MemoryBackend::new()),
        }
    }
}

impl MootGroupStore<RedbBackend> {
    pub fn open(path: impl AsRef<Path>, moot_id: [u8; 32]) -> Result<Self, MootGroupStoreError> {
        Ok(Self {
            moot_id,
            directory: None,
            store: MunimentStore::new(RedbBackend::open(path)?),
        })
    }
}

impl<B: Backend + Clone> MootGroupStore<B> {
    pub(crate) fn with_directory(mut self, directory: PlaceDirectory<B>) -> Self {
        self.directory = Some(directory);
        self
    }

    pub fn sync_store(&self) -> MunimentStore<B, MootGroupExt> {
        self.store.clone()
    }

    pub async fn accept(
        &self,
        operation: &Operation<MootGroupExt>,
    ) -> Result<bool, MootGroupStoreError> {
        let processor = self.processor().await?;
        match processor.process(operation).await {
            Err(ProcessError::Rejected(reason)) if reason.code == waiting::WAIT => {
                self.hold(operation).await?;
                // A presentation can race the first check.
                self.reconsider().await?;
                Ok(self.get(&operation.hash).await?.is_some())
            }
            result => Ok(result?.inserted()),
        }
    }

    pub async fn get(
        &self,
        hash: &Hash,
    ) -> Result<Option<Operation<MootGroupExt>>, MootGroupStoreError> {
        Ok(self.store.get_operation(hash).await?)
    }

    pub async fn author_seed(
        &self,
        signing_seed: [u8; 32],
        action: MootMembershipAction,
    ) -> Result<Operation<MootGroupExt>, MootGroupStoreError> {
        self.author_seed_inner(signing_seed, action, None).await
    }

    pub async fn author_seed_with_commitment(
        &self,
        signing_seed: [u8; 32],
        action: MootMembershipAction,
        commitment: MembershipCommitment,
    ) -> Result<Operation<MootGroupExt>, MootGroupStoreError> {
        self.author_seed_inner(signing_seed, action, Some(commitment))
            .await
    }

    async fn author_seed_inner(
        &self,
        signing_seed: [u8; 32],
        action: MootMembershipAction,
        commitment: Option<MembershipCommitment>,
    ) -> Result<Operation<MootGroupExt>, MootGroupStoreError> {
        let key = SigningKey::from_bytes(&signing_seed);
        let writer = *key.verifying_key().as_bytes();
        let sign = move |bytes: &[u8]| Ok(key.sign(bytes).to_bytes());
        self.author_record(writer, sign, (None, None), action, commitment, None)
            .await
    }

    pub async fn author_for_identity<P: IdentityProvider + ?Sized>(
        &self,
        identity: &P,
        action: MootMembershipAction,
    ) -> Result<Operation<MootGroupExt>, MootGroupStoreError> {
        self.author_for_identity_inner(identity, action, None, None)
            .await
    }

    pub async fn author_for_identity_with_commitment<P: IdentityProvider + ?Sized>(
        &self,
        identity: &P,
        action: MootMembershipAction,
        commitment: MembershipCommitment,
    ) -> Result<Operation<MootGroupExt>, MootGroupStoreError> {
        self.author_for_identity_inner(identity, action, Some(commitment), None)
            .await
    }

    pub async fn approve_commitment<P: IdentityProvider + ?Sized>(
        &self,
        identity: &P,
        request: &MembershipCommitmentRequest,
    ) -> Result<Operation<MootGroupExt>, MootGroupStoreError> {
        if request.moot_id != self.moot_id
            || request.manager != identity.master_public_key().to_bytes()
        {
            return Err(MootGroupStoreError::InvalidRequest);
        }
        let state = self.materialize().await?;
        if state.pending != 0
            || state.group.auth_heads() != request.auth_heads
            || !state.group.members().iter().any(|(id, role)| {
                *id == request.manager && role.level == super::AccessLevel::Manage
            })
        {
            return Err(MootGroupStoreError::InvalidRequest);
        }
        self.author_for_identity_inner(
            identity,
            request.action.clone(),
            Some(request.commitment.clone()),
            Some(state.group),
        )
        .await
    }

    async fn author_for_identity_inner<P: IdentityProvider + ?Sized>(
        &self,
        identity: &P,
        action: MootMembershipAction,
        commitment: Option<MembershipCommitment>,
        reviewed: Option<MootGroup>,
    ) -> Result<Operation<MootGroupExt>, MootGroupStoreError> {
        let salt = membership_identity_salt(self.moot_id);
        let attestation = identity.attest_derived_key(&salt)?;
        let writer = identity.derived_public_key(&salt)?.to_bytes();
        let sign = |bytes: &[u8]| {
            identity
                .sign_derived(&salt, bytes)
                .map(|(_, signature)| signature)
                .map_err(|error| error.to_string())
        };
        self.author_record(
            writer,
            sign,
            (Some(attestation), None),
            action,
            commitment,
            reviewed,
        )
        .await
    }

    pub async fn author_with_device(
        &self,
        persona: [u8; 32],
        keys: &dyn identity::DeviceKeyProvider,
        action: MootMembershipAction,
    ) -> Result<Operation<MootGroupExt>, MootGroupStoreError> {
        let id = identity::PersonaId::for_master(&persona);
        let label = super::super::directory::writer_label(self.moot_id);
        let key = keys.author_public_key(id, label.as_bytes())?.to_bytes();
        let sign = |msg: &[u8]| keys.author_sign(id, label.as_bytes(), msg)
            .map(|signature| signature.to_bytes()).map_err(|error| error.to_string());
        self.author_record(key, sign, (None, Some(persona)), action, None, None).await
    }

    pub async fn author_listed(
        &self, writer: &Writer, action: MootMembershipAction, commitment: Option<MembershipCommitment>,
    ) -> Result<Operation<MootGroupExt>, MootGroupStoreError> {
        let persona = writer.persona().ok_or(MootGroupWireError::NeedsDirectory)?;
        self.author_record(
            writer.public_key(), writer.signer(), (None, Some(persona)), action, commitment, None,
        ).await
    }

    async fn author_record(
        &self,
        writer: [u8; 32],
        sign: impl Fn(&[u8]) -> Result<[u8; 64], String>,
        proof: (Option<insigne::DerivedKeyAttestation>, Option<[u8; 32]>),
        action: MootMembershipAction,
        commitment: Option<MembershipCommitment>,
        reviewed: Option<MootGroup>,
    ) -> Result<Operation<MootGroupExt>, MootGroupStoreError> {
        let group = match reviewed {
            Some(group) => group,
            None => self.group().await?,
        };
        let (author_attestation, persona) = proof;
        let extensions = MootGroupExt {
            persona,
            moot_id: self.moot_id,
            commitment,
        };
        extensions.validate(&action)?;
        if extensions.commitment.is_some()
            && let MootMembershipAction::Demote { member, .. } = &action
            && !group
                .members()
                .iter()
                .any(|(id, access)| id == member && access.level >= super::AccessLevel::Write)
        {
            return Err(MootGroupWireError::InvalidCommitment.into());
        }
        let dependencies = group.auth_heads();
        let record = MootMembershipRecord {
            action,
            dependencies,
            author_attestation,
        };
        validate_record(&record).map_err(ProcessError::Rejected)?;
        let author =
            VerifyingKey::from_bytes(&writer).map_err(|_| SigningRefusal::InvalidWriter)?;
        let (seq_num, backlink) = match self.latest(&author).await? {
            Some(previous) => (previous.header.seq_num + 1, Some(*previous.hash.as_bytes())),
            None => (0, None),
        };
        let operation = sign_record(writer, sign, extensions, &record, seq_num, backlink)?;
        let processor = self.processor().await?;
        processor.preflight(&operation)?;
        let translated = admitted_change(&operation)?;
        let mut preflight = group;
        preflight.apply_verified(&translated)?;
        // Local work never waits on a missing document.
        self.processor().await?.process(&operation).await?;
        Ok(operation)
    }

    async fn latest(
        &self,
        author: &VerifyingKey,
    ) -> Result<Option<Operation<MootGroupExt>>, MootGroupStoreError> {
        Ok(self.store.get_latest_entry(author, &LOG_ID).await?)
    }

    pub async fn group(&self) -> Result<MootGroup, MootGroupStoreError> {
        Ok(self.materialize().await?.group)
    }

    pub async fn snapshot(&self) -> Result<MootGroupSnapshot, MootGroupStoreError> {
        let materialized = self.materialize().await?;
        Ok(MootGroupSnapshot {
            group: self.moot_id,
            epoch: materialized.group.epoch(),
            members: materialized.group.member_snapshots(),
            auth_heads: materialized.group.auth_heads(),
            retained_operations: materialized.retained,
            pending_operations: materialized.pending,
            rejected_operations: materialized.rejected,
        })
    }

    async fn materialize(&self) -> Result<MaterializedGroup, MootGroupStoreError> {
        self.reconsider().await?;
        let operations = self.operations().await?;
        let retained = operations.len();
        let mut pending: Vec<_> = operations
            .iter()
            .map(|op| {
                admitted_change(op)
                    .map(|change| (change, op.header.extensions.commitment.is_some()))
            })
            .collect::<Result<_, _>>()?;
        pending.sort_by_key(|(operation, _)| operation.id);

        let mut group = MootGroup::new(self.moot_id);
        let mut accepted = BTreeSet::new();
        let mut rejected = 0;
        loop {
            let before = pending.len();
            let mut next = Vec::new();
            for (operation, committed) in pending {
                if operation
                    .dependencies
                    .iter()
                    .all(|dependency| accepted.contains(dependency))
                {
                    if (!committed || eligible_at_frontier(&group, &operation))
                        && group.apply_verified(&operation).is_ok()
                    {
                        if committed {
                            group.commitments.insert(operation.id);
                        }
                        accepted.insert(operation.id);
                    } else {
                        rejected += 1;
                    }
                } else {
                    next.push((operation, committed));
                }
            }
            if next.is_empty() || next.len() == before {
                pending = next;
                break;
            }
            pending = next;
        }
        Ok(MaterializedGroup {
            group,
            retained,
            pending: pending.len(),
            rejected,
        })
    }

    pub async fn operations(&self) -> Result<Vec<Operation<MootGroupExt>>, MootGroupStoreError> {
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

    pub async fn drop_records(&self) -> Result<Vec<DropRecord>, MootGroupStoreError> {
        Ok(self
            .operations()
            .await?
            .iter()
            .map(|operation| operation_record(operation, true))
            .collect())
    }

    pub async fn accept_drop_records(
        &self,
        records: &[DropRecord],
    ) -> Result<u64, MootGroupStoreError> {
        let mut accepted = 0;
        for record in records {
            let Some(operation) = decode_operation_record::<MootGroupExt>(record)
                .map_err(|error| MootGroupStoreError::Drop(error.to_string()))?
            else {
                continue;
            };
            if operation.body.is_none() {
                return Err(MootGroupStoreError::Wire(MootGroupWireError::MissingBody));
            }
            accepted += u64::from(self.accept(&operation).await?);
        }
        Ok(accepted)
    }
}

fn eligible_at_frontier(group: &MootGroup, operation: &MootGroupOperation) -> bool {
    use p2panda_auth::group::{GroupAction, GroupMember};
    let GroupAction::Demote {
        member: GroupMember::Individual(member),
        ..
    } = &operation.action
    else {
        return matches!(operation.action, GroupAction::Remove { .. });
    };
    super::MootGroupCrdt::members_at(
        &group.state,
        operation.dependencies.iter().copied().collect(),
        group.group,
    )
    .is_ok_and(|members| {
        members
            .iter()
            .any(|(id, access)| id == member && access.level >= super::AccessLevel::Write)
    })
}

struct MaterializedGroup {
    group: MootGroup,
    retained: usize,
    pending: usize,
    rejected: usize,
}

#[cfg(test)]
mod approval_tests;
#[cfg(test)]
mod tests;
