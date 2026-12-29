use insigne::CheckFault;
use personae::AttestationKeys;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::parking::{
    ParkedHeader, Parking, ParkingLimits, ParkingStatus, ReadmitReport, Readmitted,
};
use crate::pruning::{EpochNeed, EpochNeedReason, LaneEpochReport};
use crate::{AllowAllAuthority, AuthorityOperation, AuthorityState, CommonsAuthority, GroupKeys};
use insigne::DerivedKeyAttestation;
use muniment::{Backend, MemoryBackend, StoreError, WriteOp};
use murm_sync::JoinedSpace;
use murm_sync::{PeerSource, SpaceHost};
use p2panda_core::cbor::{decode_cbor_strict, encode_cbor};
use p2panda_core::{Body, Hash, Header, Operation, Topic, VerifyingKey};
use p2panda_encryption::data_scheme::GroupSecretId;
use p2panda_store::topics::TopicStore;
use personae::{IdentityError, IdentityProvider};
use proofs::Digest;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use servitor::{Cap, Mode, Subject};
use stickleback::{
    Admission, CausalEntry, CausalError, CausalLimits, CheckpointAuthority, DataKeyring,
    EpochCheckpointBasis, EpochHold, EpochHoldReason, EpochPruningProposal, EpochRetentionFacts,
    EpochRetentionReason, GroupCiphertext, GroupCryptoError, GroupEncryptionMode,
    GroupEncryptionProfile, JoinError, MunimentStore, OperationPolicy, OperationProcessor,
    PendingCausalOperation, ProcessError, Reject, StoreTarget, Writer, author_head,
    causal_projection, observed_frontier, propose_epoch_pruning, validate_causal_metadata,
};

pub const COMMONS_CHAT_LANE: &str = "commons/chat/v1";

const CHAT_LOG: u64 = 0;
const CHAT_CHECKPOINT_LOG: u64 = 1;
const CHAT_AUTHORED_VERSION: u16 = 1;
pub const CHAT_CHECKPOINT_VERSION: u16 = 2;
const CHAT_LIMITS: CausalLimits = CausalLimits {
    max_parents: 64,
    max_payload_bytes: 1024 * 1024,
};

pub const COMMONS_CHAT_PROFILE: GroupEncryptionProfile = GroupEncryptionProfile::bounded_durable();

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChatClass {
    #[default]
    Channel,
    Message,
    Checkpoint,
    MessageEdit,
    MessageDelete,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatExt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona: Option<[u8; 32]>,
    pub space_id: [u8; 32],
    pub class: ChatClass,
    #[serde(default)]
    pub parents: Vec<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<ChatCheckpointLink>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatCheckpointLink {
    pub version: u16,
    pub previous: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Channel {
    pub id: String,
    pub title: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub channel: String,
    pub body: String,
    pub sent_at_ms: u64,
    pub reply_to: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageEdit {
    pub original: [u8; 32],
    pub body: String,
    pub edited_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageDelete {
    pub original: [u8; 32],
    pub deleted_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChatEvent {
    Channel(Channel),
    Message(Message),
    MessageEdit(MessageEdit),
    MessageDelete(MessageDelete),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ChatAuthored<T> {
    version: u16,
    payload: T,
    #[serde(default)]
    author_attestation: Option<DerivedKeyAttestation>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ChatAuthorBindingError {
    #[error("conflicting chat author proofs")]
    ConflictingProofs,
    #[error("unsupported authored-chat payload version {0}")]
    UnsupportedVersion(u16),
    #[error("derived chat-author attestation does not check for this space: {0}")]
    InvalidAttestation(CheckFault),
    #[error("derived chat-author attestation contains an invalid key")]
    InvalidDerivedKey,
    #[error("derived chat-author attestation does not bind the operation signer")]
    SignerMismatch,
    #[error("derived chat-author attestation contains an invalid root key")]
    InvalidRoot,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthoredMessage {
    pub operation: [u8; 32],
    pub author: [u8; 32],
    pub message: Message,
    #[serde(default)]
    pub latest_edit: Option<[u8; 32]>,
    #[serde(default)]
    pub edited_at_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedMessage {
    pub original: [u8; 32],
    pub author: [u8; 32],
    pub deletion: [u8; 32],
    pub deleted_at_ms: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChatProjection {
    pub channels: Vec<Channel>,
    pub messages: Vec<AuthoredMessage>,
    pub deleted_messages: Vec<DeletedMessage>,
    pub pending: Vec<PendingCausalOperation>,
    pub pending_authority: Vec<AuthorityOperation>,
    pub revoked: Vec<AuthorityOperation>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatCheckpointSnapshot {
    pub channels: Vec<Channel>,
    pub messages: Vec<AuthoredMessage>,
    #[serde(default)]
    pub deleted_messages: Vec<DeletedMessage>,
    #[serde(default)]
    pub covered: Vec<ChatCoveredAuthor>,
    #[serde(default)]
    pub channel_writes: Vec<ChatChannelWrite>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatCoveredAuthor {
    pub author: [u8; 32],
    pub operations: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatChannelWrite {
    pub operation: [u8; 32],
    pub author: [u8; 32],
    pub channel: Channel,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatAuthorFrontier {
    pub author: [u8; 32],
    pub seq_num: u32,
    pub operation: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ChatEpochHoldReason {
    PendingCausality,
    AuthorityReevaluation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatEpochHold {
    pub epoch: GroupSecretId,
    pub reason: ChatEpochHoldReason,
    pub operations: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatCheckpoint {
    pub version: u16,
    pub space_id: [u8; 32],
    pub authority_revision: Digest,
    #[serde(default)]
    pub previous_checkpoint: Option<[u8; 32]>,
    pub causal_frontier: Vec<[u8; 32]>,
    pub author_frontiers: Vec<ChatAuthorFrontier>,
    pub epoch_inventory: Vec<GroupSecretId>,
    pub current_epoch: GroupSecretId,
    pub holds: Vec<ChatEpochHold>,
    pub snapshot: ChatCheckpointSnapshot,
    pub snapshot_commitment: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatCheckpointAuthority {
    authority_revision: Digest,
    signers: BTreeSet<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredChatCheckpoint {
    pub operation: [u8; 32],
    pub checkpoint: ChatCheckpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfflineMemberEpochHold {
    pub member: [u8; 32],
    pub epoch: GroupSecretId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfflineMemberRecovery {
    Resume,
    BootstrapRequired { checkpoint: Option<Digest> },
}

#[derive(Debug, thiserror::Error)]
pub enum ChatError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Process(#[from] ProcessError),
    #[error(transparent)]
    Causal(#[from] CausalError),
    #[error(transparent)]
    Crypto(#[from] GroupCryptoError),
    #[error(transparent)]
    Signing(#[from] stickleback::SigningRefusal),
    #[error("chat checkpoint: {0}")]
    Checkpoint(String),
    #[error("unsupported chat checkpoint version {0}")]
    UnsupportedCheckpointVersion(u16),
    #[error("message mutation: {0}")]
    MessageMutation(String),
    #[error("chat wire: {0}")]
    Wire(String),
    #[error(transparent)]
    AuthorBinding(#[from] ChatAuthorBindingError),
}

#[derive(Debug, thiserror::Error)]
pub enum ChatReplicaIdentityError {
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error("identity provider returned an invalid chat-writer attestation: {0}")]
    InvalidAttestation(CheckFault),
    #[error("identity provider attested a different chat writer")]
    WriterMismatch,
    #[error("identity provider attested a different stable Personae root")]
    RootMismatch,
}

#[derive(Clone)]
struct ChatPolicy {
    space_id: [u8; 32],
    keys: Arc<DataKeyring>,
    projected_message_authors: BTreeMap<[u8; 32], [u8; 32]>,
    checkpoint_authority: Option<ChatCheckpointAuthority>,
    current_checkpoint: Option<StoredChatCheckpoint>,
    data: Vec<StoredChatOperation>,
}

enum ChatLog<'a> {
    Data,
    Checkpoint {
        authority: &'a ChatCheckpointAuthority,
        link: ChatCheckpointLink,
    },
}

impl ChatLog<'_> {
    fn id(&self) -> u64 {
        match self {
            Self::Data => CHAT_LOG,
            Self::Checkpoint { .. } => CHAT_CHECKPOINT_LOG,
        }
    }
}

#[derive(Clone)]
struct StoredChatOperation {
    operation: Operation<ChatExt>,
    log_id: u64,
}

pub struct ChatReplica<B: Backend + Clone> {
    store: MunimentStore<B, ChatExt>,
    space_id: [u8; 32],
    signer: Writer,
    stable_author: [u8; 32],
    author_attestation: Option<DerivedKeyAttestation>,
    keys: GroupKeys,
    retention: GroupEncryptionProfile,
    checkpoint_authority: Option<ChatCheckpointAuthority>,
    parking: Parking,
}

impl ChatReplica<MemoryBackend> {
    pub fn in_memory(
        space_id: [u8; 32],
        signing_seed: [u8; 32],
        keys: impl Into<GroupKeys>,
    ) -> Self {
        Self::new(MemoryBackend::new(), space_id, signing_seed, keys)
    }

    pub fn in_memory_for_identity(
        space_id: [u8; 32],
        identity: Arc<dyn IdentityProvider>,
        keys: impl Into<GroupKeys>,
    ) -> Result<Self, ChatReplicaIdentityError> {
        Self::for_identity(MemoryBackend::new(), space_id, identity, keys)
    }
}

impl<B: Backend + Clone + Send + Sync + 'static> ChatReplica<B> {
    pub async fn join(
        &self,
        host: &SpaceHost,
        peers: &impl PeerSource,
    ) -> Result<JoinedSpace<ChatExt>, JoinError> {
        let store = self.sync_store();
        let accept_store = self.store.clone();
        let space_id = self.space_id;
        let keys = self.keys.clone();
        let checkpoint_authority = self.checkpoint_authority.clone();
        let parking = self.parking.clone();
        JoinedSpace::join::<_, u64, _, _>(
            host,
            peers,
            stickleback::lane_id(COMMONS_CHAT_LANE, space_id),
            store,
            space_id,
            move |operation: Operation<ChatExt>| {
                let accept_store = accept_store.clone();
                let keys = keys.current();
                let checkpoint_authority = checkpoint_authority.clone();
                let parking = parking.clone();
                async move {
                    matches!(
                        accept_or_park(
                            &accept_store,
                            space_id,
                            keys,
                            checkpoint_authority,
                            &parking,
                            &operation,
                        )
                        .await,
                        Ok(true)
                    )
                }
            },
        )
        .await
    }
}

struct RetainedChatRecords {
    data: Vec<StoredChatOperation>,
    checkpoints: Vec<StoredChatOperation>,
}

impl RetainedChatRecords {
    fn fold<A: CommonsAuthority>(
        &self,
        keys: &DataKeyring,
        space_id: [u8; 32],
        authority: &A,
    ) -> Result<ChatProjection, ChatError> {
        let checkpoint = latest_checkpoint_from_records(space_id, keys, &self.checkpoints)?;
        let checkpoint = checkpoint.as_ref().map(|stored| &stored.checkpoint);
        Ok(fold_chat(keys, space_id, &self.data, checkpoint, authority)?.projection)
    }
}

#[derive(Default)]
struct CheckpointIndex<'a> {
    authors: BTreeMap<[u8; 32], [u8; 32]>,
    messages: BTreeMap<[u8; 32], &'a AuthoredMessage>,
    deleted: BTreeMap<[u8; 32], &'a DeletedMessage>,
    channels: BTreeMap<[u8; 32], &'a ChatChannelWrite>,
}

impl<'a> CheckpointIndex<'a> {
    fn new(checkpoint: Option<&'a ChatCheckpoint>) -> Self {
        let Some(checkpoint) = checkpoint else {
            return Self::default();
        };
        let snapshot = &checkpoint.snapshot;
        Self {
            authors: snapshot
                .covered
                .iter()
                .flat_map(|covered| {
                    covered
                        .operations
                        .iter()
                        .map(|operation| (*operation, covered.author))
                })
                .collect(),
            messages: snapshot
                .messages
                .iter()
                .map(|message| (message.operation, message))
                .collect(),
            deleted: snapshot
                .deleted_messages
                .iter()
                .map(|deleted| (deleted.deletion, deleted))
                .collect(),
            channels: snapshot
                .channel_writes
                .iter()
                .map(|write| (write.operation, write))
                .collect(),
        }
    }
}

struct ChatFold {
    projection: ChatProjection,
    order: Vec<usize>,
    authors: Vec<[u8; 32]>,
    channel_writes: BTreeMap<(String, [u8; 32]), ChatChannelWrite>,
}

struct CheckpointContent {
    causal_frontier: Vec<[u8; 32]>,
    author_frontiers: Vec<ChatAuthorFrontier>,
    snapshot: ChatCheckpointSnapshot,
    pending: Vec<PendingCausalOperation>,
}

#[cfg(test)]
#[path = "chat/tests.rs"]
mod tests;

#[path = "chat/writing.rs"]
mod writing;

#[path = "chat/checkpoint_ops.rs"]
mod checkpoint_ops;

#[path = "chat/checkpoint_validation.rs"]
mod checkpoint_validation;

use checkpoint_validation::{
    checkpoint_content, checkpoint_link, covered_operations, latest_checkpoint_from_records,
    validate_checkpoint_body, validate_checkpoint_epoch_inventory, validate_checkpoint_succession,
    validate_current_checkpoint_authority, verify_checkpoint_content,
};

#[path = "chat/fold.rs"]
mod fold;

use fold::{
    causal_entries, encrypted_body, fold_chat, load_operations_from_store, split_chat_records,
};

#[path = "chat/admission.rs"]
mod admission;

pub use admission::{chat_identity_salt, chat_write_capability};

use admission::{accept_or_park, admit_onto, chat_header, decode_authored, stable_chat_author};

#[path = "chat/replica.rs"]
mod replica;

#[cfg(test)]
use checkpoint_validation::decode_checkpoint_operation;
#[cfg(test)]
use fold::decode_event;
