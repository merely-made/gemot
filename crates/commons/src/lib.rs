use insigne::CheckFault;
pub mod call;
pub mod chat;
pub mod encrypted;
mod keys;
pub mod parking;
pub mod pruning;

pub use keys::GroupKeys;

use insigne::DerivedKeyAttestation;
use muniment::Backend;
use muniment::Journal;
use p2panda_core::cbor::{decode_cbor_strict, encode_cbor};
use p2panda_core::operation::validate_operation;
use p2panda_core::{Body, Extensions, Hash, Header, Operation, Topic, VerifyingKey};
use p2panda_store::topics::TopicStore;
use periplus::{Batch, Container, GraphEdit, GraphLog, Identified, Relation, WriterId};
use personae::{Ed25519Keypair, IdentityError, IdentityProvider};
use serde::{Deserialize, Serialize};
use servitor::{AuthorityProvider, Cap, Mode, Subject, cap_path};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use stickleback::{
    Admission, CausalEntry, CausalError, CausalIndex, CausalLimits, GroupCryptoError,
    MunimentStore, OperationPolicy, OperationProcessor, PendingCausalOperation, ProcessError,
    Reject, SigningRefusal, StoreTarget, Writer, author_head, causal_projection, observed_frontier,
    stable_writer_subject, validate_causal_metadata,
};

pub const COMMONS_LOG: u64 = 0;

pub const COMMONS_CAUSAL_LIMITS: CausalLimits = CausalLimits {
    max_parents: 64,
    max_payload_bytes: 1024 * 1024,
};

pub const MAX_EDITS_PER_BATCH: usize = 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommonsExt {
    pub container: [u8; 32],
}

trait GraphHeader: Extensions {
    fn container(&self) -> [u8; 32];
    fn listed_persona(&self) -> Option<[u8; 32]> { None }
}

impl GraphHeader for CommonsExt {
    fn container(&self) -> [u8; 32] {
        self.container
    }
}

pub type CommonsBatch = Batch<Container, Relation>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommonsRecord {
    pub batch: CommonsBatch,
    #[serde(default)]
    pub parents: Vec<[u8; 32]>,
    #[serde(default)]
    pub writer_attestation: Option<DerivedKeyAttestation>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("commons operation has no body")]
    MissingBody,
    #[error("commons operation body is not a record")]
    Malformed,
}

pub fn to_operation(
    signing_seed: [u8; 32],
    container: [u8; 32],
    batch: &CommonsBatch,
    parents: Vec<[u8; 32]>,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
) -> Operation<CommonsExt> {
    to_operation_with_attestation(
        signing_seed,
        container,
        batch,
        parents,
        seq_num,
        backlink,
        None,
    )
}

pub fn to_operation_with_attestation(
    signing_seed: [u8; 32],
    container: [u8; 32],
    batch: &CommonsBatch,
    parents: Vec<[u8; 32]>,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
    writer_attestation: Option<DerivedKeyAttestation>,
) -> Operation<CommonsExt> {
    writer_operation(
        &seed_writer(signing_seed),
        container,
        batch,
        parents,
        seq_num,
        backlink,
        writer_attestation,
    )
    .expect("an in-process writer signs")
}

pub(crate) fn seed_writer(signing_seed: [u8; 32]) -> Writer {
    Writer::in_process(&Ed25519Keypair::from_seed(signing_seed))
}

pub(crate) fn writer_operation(
    writer: &Writer,
    container: [u8; 32],
    batch: &CommonsBatch,
    parents: Vec<[u8; 32]>,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
    writer_attestation: Option<DerivedKeyAttestation>,
) -> Result<Operation<CommonsExt>, SigningRefusal> {
    let record = CommonsRecord {
        batch: batch.clone(),
        parents,
        writer_attestation,
    };
    let body_bytes = encode_cbor(&record).expect("a commons record always CBOR-encodes");
    let body = Body::from_bytes(&body_bytes);
    let header = writer.header(
        Header::builder()
            .body(&body_bytes)
            .seq_num(seq_num)
            .backlink(backlink.map(Hash::from)),
        CommonsExt { container },
    )?;
    let hash = header.hash();
    Ok(Operation {
        hash,
        header,
        body: Some(body),
    })
}

pub fn commons_identity_salt(container: [u8; 32]) -> Vec<u8> {
    let mut salt = Vec::with_capacity(65);
    salt.extend_from_slice(b"mere.commons.writer.v1/");
    salt.extend_from_slice(&container);
    salt
}

fn stable_subject<E: GraphHeader>(
    operation: &Operation<E>,
    record: &CommonsRecord,
) -> Result<[u8; 32], Reject> {
    // Only the encrypted replica has a named header. Its admission and
    // re-admission both check the signature and current place directory.
    if let Some(persona) = operation.header.extensions.listed_persona() {
        if record.writer_attestation.is_some() {
            return Err(Reject::new("commons-author", "conflicting author proofs"));
        }
        return Ok(persona);
    }
    stable_writer_subject(
        *operation.header.verifying_key.as_bytes(),
        record.writer_attestation.as_ref(),
        &commons_identity_salt(operation.header.extensions.container()),
    )
    .map_err(|error| Reject::new(error.code(), error.to_string()))
}

pub const COMMONS_GRAPH_LANE: &str = "commons/graph/v1";

pub fn commons_write_capability(container: [u8; 32]) -> Cap {
    let hex: String = container.iter().map(|byte| format!("{byte:02x}")).collect();
    Cap::scope(&format!("commons/container/{hex}"))
        .expect("a fixed prefix plus lowercase hex is a valid scope")
}

pub fn from_operation(op: &Operation<CommonsExt>) -> Result<CommonsRecord, WireError> {
    let body = op.body.as_ref().ok_or(WireError::MissingBody)?;
    decode_cbor_strict(body.to_bytes().as_slice()).map_err(|_| WireError::Malformed)
}

struct CommonsPolicy {
    container: [u8; 32],
}

impl OperationPolicy<CommonsExt> for CommonsPolicy {
    type LogId = u64;

    fn admit(&self, operation: &Operation<CommonsExt>) -> Result<Admission<Self::LogId>, Reject> {
        if operation.header.extensions.container != self.container {
            return Err(Reject::new(
                "wrong-container",
                "operation addresses a different container",
            ));
        }
        if validate_operation(operation).is_err() || operation.hash != operation.header.hash() {
            return Err(Reject::new(
                "bad-operation",
                "operation header or body commitment is invalid",
            ));
        }
        let record = from_operation(operation)
            .map_err(|err| Reject::new("invalid-commons-batch", err.to_string()))?;
        validate_causal_metadata(operation, &record.parents, COMMONS_CAUSAL_LIMITS)
            .map_err(|err| Reject::new("invalid-commons-causality", err.to_string()))?;
        check_batch(operation, &record)?;
        Ok(Admission::keep(StoreTarget::new(
            Topic::from(self.container),
            COMMONS_LOG,
        )))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MaterializeError {
    #[error(transparent)]
    Store(#[from] muniment::StoreError),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    Causal(#[from] CausalError),
    #[error("stored commons operation has an invalid writer binding: {0}")]
    WriterBinding(String),
    #[error("stored encrypted commons operation: {0}")]
    Encrypted(Reject),
}

#[derive(Clone)]
struct StoredRecord<E = CommonsExt> {
    operation: Operation<E>,
    record: CommonsRecord,
    log_id: u64,
}

type RemovalIndex<'a> = BTreeMap<&'a <Container as Identified>::Id, Vec<usize>>;

pub async fn accept_into<B: Backend + Clone + Send + Sync + 'static>(
    store: &MunimentStore<B, CommonsExt>,
    container: [u8; 32],
    op: &Operation<CommonsExt>,
) -> Result<bool, stickleback::ProcessError> {
    let processor = OperationProcessor::new(store.clone(), CommonsPolicy { container });
    processor.preflight(op)?;
    let record =
        from_operation(op).map_err(|err| Reject::new("invalid-commons-batch", err.to_string()))?;
    validate_counter_frontier(store, op, &record, |stored| {
        from_operation(stored)
            .map_err(|err| Reject::new("invalid-stored-commons-batch", err.to_string()))
    })
    .await?;
    Ok(processor.process(op).await?.inserted())
}

pub struct CommonsProjection {
    pub graph: GraphLog<Container, Relation>,
    pub pending: Vec<PendingCausalOperation>,
    pub pending_authority: Vec<AuthorityOperation>,
    pub revoked: Vec<AuthorityOperation>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityOperation {
    pub operation: [u8; 32],
    pub subject: [u8; 32],
    pub capability: Cap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityState {
    Effective,
    Pending,
    Revoked,
}

pub trait CommonsAuthority {
    fn classify(&self, subject: Subject, capability: &Cap, mode: Mode) -> AuthorityState;
}

pub struct ServitorAuthorityView<'a, A> {
    pub provider: &'a A,
    pub revoked_subjects: &'a BTreeSet<[u8; 32]>,
}

pub struct GemotAuthorityView<'a> {
    pub authority: gemot::moot::MootAuthority<'a>,
}

impl CommonsAuthority for GemotAuthorityView<'_> {
    fn classify(&self, subject: Subject, capability: &Cap, mode: Mode) -> AuthorityState {
        if self.authority.covers(subject, capability, mode) {
            return AuthorityState::Effective;
        }

        let needed = cap_path(capability);
        let withdrawn_current_grant = self
            .authority
            .delegations
            .projections(
                self.authority.moot_id,
                self.authority.rules,
                self.authority.now_ms,
            )
            .into_iter()
            .any(|grant| {
                grant.subject == subject.0
                    && grant.not_before_ms <= self.authority.now_ms
                    && grant
                        .expires_at_ms
                        .is_none_or(|expires| self.authority.now_ms <= expires)
                    && !grant.active
                    && path_covers(&grant.path_prefix, &needed)
            });

        if withdrawn_current_grant {
            AuthorityState::Revoked
        } else {
            AuthorityState::Pending
        }
    }
}

fn path_covers(prefix: &str, path: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

impl<A: AuthorityProvider> CommonsAuthority for ServitorAuthorityView<'_, A> {
    fn classify(&self, subject: Subject, capability: &Cap, mode: Mode) -> AuthorityState {
        if self.revoked_subjects.contains(&subject.0) {
            AuthorityState::Revoked
        } else if self.provider.covers(subject, capability, mode) {
            AuthorityState::Effective
        } else {
            AuthorityState::Pending
        }
    }
}

struct AllowAllAuthority;

impl CommonsAuthority for AllowAllAuthority {
    fn classify(&self, _subject: Subject, _capability: &Cap, _mode: Mode) -> AuthorityState {
        AuthorityState::Effective
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ReplicaError {
    #[error(transparent)]
    Materialize(#[from] MaterializeError),
    #[error(transparent)]
    Process(#[from] ProcessError),
    #[error("local authoring is blocked by {0} operations with missing causal history")]
    PendingHistory(usize),
    #[error("one authoring turn must append exactly one batch, appended {0}")]
    BatchCount(usize),
    #[error(transparent)]
    Crypto(#[from] GroupCryptoError),
    #[error(transparent)]
    Signing(#[from] SigningRefusal),
}

struct AuthoredBatch {
    batch: CommonsBatch,
    parents: Vec<[u8; 32]>,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
}

fn author_batch<E: GraphHeader>(
    records: &[StoredRecord<E>],
    writer: WriterId,
    author: [u8; 32],
    edit: impl FnOnce(&mut GraphLog<Container, Relation>),
) -> Result<AuthoredBatch, ReplicaError> {
    let entries = causal_entries(records);
    let parents = observed_frontier(&entries).map_err(MaterializeError::from)?;
    let (journal, pending) = causal_journal(records)?;
    if !pending.is_empty() {
        return Err(ReplicaError::PendingHistory(pending.len()));
    }
    let mut shared = GraphLog::replay_for_writer(journal, writer);
    let before = shared.log().entries().len();
    edit(&mut shared);
    let appended = shared.log().entries().len().saturating_sub(before);
    if appended != 1 {
        return Err(ReplicaError::BatchCount(appended));
    }
    let batch = shared
        .log()
        .entries()
        .get(before)
        .expect("an edit appends exactly one batch")
        .clone();
    let (seq_num, backlink) =
        author_head(&entries, author, &COMMONS_LOG).map_err(MaterializeError::from)?;
    Ok(AuthoredBatch {
        batch,
        parents,
        seq_num,
        backlink,
    })
}

fn derived_writer(
    identity: Arc<dyn IdentityProvider>,
    container: [u8; 32],
) -> Result<(WriterId, Writer, DerivedKeyAttestation), ReplicaIdentityError> {
    let salt = commons_identity_salt(container);
    let writer_attestation = identity.attest_derived_key(&salt)?;
    let signer = Writer::derived(identity, &salt)?;
    let checked = writer_attestation
        .check(&salt)
        .map_err(ReplicaIdentityError::InvalidAttestation)?;
    let writer = WriterId(signer.public_key());
    if *checked.derived() != writer.0 {
        return Err(ReplicaIdentityError::WriterMismatch);
    }
    Ok((writer, signer, writer_attestation))
}

#[derive(Debug, thiserror::Error)]
pub enum ReplicaIdentityError {
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error("identity provider returned an invalid Commons writer attestation: {0}")]
    InvalidAttestation(CheckFault),
    #[error("identity provider attested a different Commons writer")]
    WriterMismatch,
}

pub struct Replica<B: Backend + Clone + Send + Sync + 'static> {
    store: MunimentStore<B, CommonsExt>,
    container: [u8; 32],
    writer: WriterId,
    signer: Writer,
    writer_attestation: Option<DerivedKeyAttestation>,
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[path = "replica.rs"]
mod replica;

#[path = "projection.rs"]
mod projection;

pub use projection::{materialize, materialize_projection, materialize_with_authority};

use projection::{
    causal_entries, causal_journal, check_batch, fold_with_authority, load_operations,
    load_plaintext_records, load_records, validate_counter_frontier,
};
