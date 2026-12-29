use std::collections::BTreeMap;
use std::sync::Arc;

use insigne::DerivedKeyAttestation;
use muniment::{Backend, WriteOp};
use murm_sync::{JoinedSpace, PeerSource, SpaceHost, StreamSession, StreamSync};
use p2panda_core::cbor::{decode_cbor_strict, encode_cbor};
use p2panda_core::operation::validate_operation;
use p2panda_core::{Body, Hash, Header, Operation, Topic};
use periplus::{Container, GraphLog, Relation, WriterId};
use personae::IdentityProvider;
use serde::{Deserialize, Serialize};
use stickleback::{
    Admission, DataKeyring, GroupCiphertext, GroupSecretId, JoinError, MunimentStore,
    OperationPolicy, OperationProcessor, ProcessError, Reject, StoreTarget, Writer, lane_id,
    validate_causal_metadata,
};

use crate::parking::{
    ParkedHeader, Parking, ParkingLimits, ParkingStatus, ReadmitReport, Readmitted,
};
use crate::pruning::{EpochNeed, EpochNeedReason, LaneEpochReport};
use crate::{
    AllowAllAuthority, AuthoredBatch, COMMONS_CAUSAL_LIMITS, COMMONS_LOG, CommonsAuthority,
    CommonsBatch, CommonsProjection, CommonsRecord, GraphHeader, GroupKeys, MaterializeError,
    ReplicaError, ReplicaIdentityError, StoredRecord, author_batch, check_batch, derived_writer,
    fold_with_authority, load_operations, load_records, validate_counter_frontier,
};

pub const COMMONS_ENCRYPTED_GRAPH_LANE: &str = "commons/graph/encrypted/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GraphEncryption {
    GroupData,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedCommonsExt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona: Option<[u8; 32]>,
    pub encryption: GraphEncryption,
    pub container: [u8; 32],
    pub parents: Vec<[u8; 32]>,
}

impl GraphHeader for EncryptedCommonsExt {
    fn listed_persona(&self) -> Option<[u8; 32]> { self.persona }
    fn container(&self) -> [u8; 32] {
        self.container
    }
}

#[derive(Serialize, Deserialize)]
struct SealedRecord {
    batch: CommonsBatch,
    writer_attestation: Option<DerivedKeyAttestation>,
}

fn envelope(operation: &Operation<EncryptedCommonsExt>) -> Result<GroupCiphertext, Reject> {
    let body = operation.body.as_ref().ok_or_else(|| {
        Reject::new(
            "invalid-commons-ciphertext",
            "encrypted commons operation has no body",
        )
    })?;
    decode_cbor_strict(body.to_bytes().as_slice())
        .map_err(|error| Reject::new("invalid-commons-ciphertext", error.to_string()))
}

fn open_record(
    keys: &DataKeyring,
    operation: &Operation<EncryptedCommonsExt>,
) -> Result<CommonsRecord, Reject> {
    let plaintext = keys
        .open(&envelope(operation)?)
        .map_err(|error| Reject::new("unreadable-commons-record", error.to_string()))?;
    let sealed: SealedRecord = decode_cbor_strict(plaintext.as_slice())
        .map_err(|error| Reject::new("invalid-commons-batch", error.to_string()))?;
    Ok(CommonsRecord {
        batch: sealed.batch,
        parents: operation.header.extensions.parents.clone(),
        writer_attestation: sealed.writer_attestation,
    })
}

struct EncryptedCommonsPolicy {
    container: [u8; 32],
    keys: Arc<DataKeyring>,
}

fn sealed_header(
    container: [u8; 32],
    operation: &Operation<EncryptedCommonsExt>,
) -> Result<GroupCiphertext, Reject> {
    let extensions = &operation.header.extensions;
    if extensions.container != container {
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
    validate_causal_metadata(operation, &extensions.parents, COMMONS_CAUSAL_LIMITS)
        .map_err(|err| Reject::new("invalid-commons-causality", err.to_string()))?;
    envelope(operation)
}

impl OperationPolicy<EncryptedCommonsExt> for EncryptedCommonsPolicy {
    type LogId = u64;

    fn admit(
        &self,
        operation: &Operation<EncryptedCommonsExt>,
    ) -> Result<Admission<Self::LogId>, Reject> {
        sealed_header(self.container, operation)?;
        check_batch(operation, &open_record(&self.keys, operation)?)?;
        Ok(Admission::keep(StoreTarget::new(
            Topic::from(self.container),
            COMMONS_LOG,
        )))
    }
}

async fn accept_into<B: Backend + Clone + Send + Sync + 'static>(
    store: &MunimentStore<B, EncryptedCommonsExt>,
    container: [u8; 32],
    keys: &GroupKeys,
    parking: &Parking,
    operation: &Operation<EncryptedCommonsExt>,
) -> Result<bool, ProcessError> {
    let keys = keys.current();
    let known = parking.known(operation, operation.header.extensions.persona)?;
    if let Ok(envelope) = sealed_header(container, operation)
        && parking
            .should_park(
                store,
                operation,
                COMMONS_LOG,
                known && keys.contains(&envelope.epoch),
            )
            .await?
        && parking
            .park(store.backend(), operation, COMMONS_LOG)
            .await?
    {
        return Ok(false);
    }
    if !known {
        return Err(Reject::new("commons-awaiting-writer", "cannot hold unknown writer").into());
    }
    admit_with(store, container, keys, operation, &[]).await
}

async fn admit_with<B: Backend + Clone + Send + Sync + 'static>(
    store: &MunimentStore<B, EncryptedCommonsExt>,
    container: [u8; 32],
    keys: Arc<DataKeyring>,
    operation: &Operation<EncryptedCommonsExt>,
    carried: &[WriteOp],
) -> Result<bool, ProcessError> {
    let processor = OperationProcessor::new(
        store.clone(),
        EncryptedCommonsPolicy {
            container,
            keys: keys.clone(),
        },
    );
    processor.preflight(operation)?;
    let record = open_record(&keys, operation)?;
    validate_counter_frontier(store, operation, &record, |stored| {
        open_record(&keys, stored)
    })
    .await?;
    if carried.is_empty() {
        return Ok(processor.process(operation).await?.inserted());
    }
    processor.process_with_writes(operation, carried).await
}

fn to_encrypted_operation(
    keys: &DataKeyring,
    signer: &Writer,
    container: [u8; 32],
    authored: AuthoredBatch,
    writer_attestation: Option<DerivedKeyAttestation>,
) -> Result<Operation<EncryptedCommonsExt>, ReplicaError> {
    let sealed = encode_cbor(&SealedRecord {
        batch: authored.batch,
        writer_attestation,
    })
    .expect("a sealed commons record always CBOR-encodes");
    let envelope = keys.seal_random(&sealed)?;
    let body_bytes = encode_cbor(&envelope).expect("a group ciphertext always CBOR-encodes");
    let header = signer.header(
        Header::builder()
            .body(&body_bytes)
            .seq_num(authored.seq_num)
            .backlink(authored.backlink.map(Hash::from)),
        EncryptedCommonsExt {
            persona: signer.persona(),
            encryption: GraphEncryption::GroupData,
            container,
            parents: authored.parents,
        },
    )?;
    Ok(Operation {
        hash: header.hash(),
        header,
        body: Some(Body::from_bytes(&body_bytes)),
    })
}

pub struct EncryptedReplica<B: Backend + Clone + Send + Sync + 'static> {
    store: MunimentStore<B, EncryptedCommonsExt>,
    container: [u8; 32],
    writer: WriterId,
    signer: Writer,
    writer_attestation: Option<DerivedKeyAttestation>,
    keys: GroupKeys,
    parking: Parking,
}

impl<B: Backend + Clone + Send + Sync + 'static> EncryptedReplica<B> {
    pub fn new(
        backend: B,
        container: [u8; 32],
        signing_seed: [u8; 32],
        keys: impl Into<GroupKeys>,
    ) -> Self {
        let signer = crate::seed_writer(signing_seed);
        let writer = WriterId(signer.public_key());
        Self {
            store: MunimentStore::new(backend),
            container,
            writer,
            signer,
            writer_attestation: None,
            keys: keys.into(),
            parking: Parking::new(COMMONS_ENCRYPTED_GRAPH_LANE, container),
        }
    }

    pub fn for_listed(
        backend: B,
        container: [u8; 32],
        signer: stickleback::Writer,
        keys: impl Into<GroupKeys>,
        place: [u8; 32],
        check: stickleback::PlaceWriterCheck,
    ) -> Result<Self, &'static str> {
        signer.persona().ok_or("missing listed graph writer")?;
        Ok(Self {
            store: MunimentStore::new(backend), container,
            writer: WriterId(signer.public_key()), signer,
            writer_attestation: None, keys: keys.into(),
            parking: Parking::new(COMMONS_ENCRYPTED_GRAPH_LANE, container).listed(place, check),
        })
    }

    pub fn for_identity(
        backend: B,
        container: [u8; 32],
        identity: Arc<dyn IdentityProvider>,
        keys: impl Into<GroupKeys>,
    ) -> Result<Self, ReplicaIdentityError> {
        let (writer, signer, writer_attestation) = derived_writer(identity, container)?;
        Ok(Self {
            store: MunimentStore::new(backend),
            container,
            writer,
            signer,
            writer_attestation: Some(writer_attestation),
            keys: keys.into(),
            parking: Parking::new(COMMONS_ENCRYPTED_GRAPH_LANE, container),
        })
    }

    pub fn with_parking_limits(mut self, limits: ParkingLimits) -> Self {
        self.parking.limits = limits;
        self
    }

    pub fn keys(&self) -> &GroupKeys {
        &self.keys
    }

    pub fn sync_store(&self) -> MunimentStore<B, EncryptedCommonsExt> {
        self.store.clone()
    }

    pub fn stream_sync(&self) -> impl StreamSession + '_ {
        StreamSync::<_, u64, EncryptedCommonsExt, _>::new(
            self.container,
            self.sync_store(),
            move |operation| async move { self.accept(&operation).await.unwrap_or(false) },
        )
    }

    pub fn writer(&self) -> WriterId {
        self.writer
    }

    pub async fn join(
        &self,
        host: &SpaceHost,
        peers: &impl PeerSource,
    ) -> Result<JoinedSpace<EncryptedCommonsExt>, JoinError> {
        let accept_store = self.store.clone();
        let container = self.container;
        let keys = self.keys.clone();
        let parking = self.parking.clone();
        JoinedSpace::join::<_, u64, _, _>(
            host,
            peers,
            lane_id(COMMONS_ENCRYPTED_GRAPH_LANE, container),
            self.sync_store(),
            container,
            move |operation: Operation<EncryptedCommonsExt>| {
                let store = accept_store.clone();
                let keys = keys.clone();
                let parking = parking.clone();
                async move {
                    accept_into(&store, container, &keys, &parking, &operation)
                        .await
                        .unwrap_or(false)
                }
            },
        )
        .await
    }

    pub async fn edit(
        &mut self,
        edit: impl FnOnce(&mut GraphLog<Container, Relation>),
    ) -> Result<Operation<EncryptedCommonsExt>, ReplicaError> {
        let keys = self.keys.current();
        let records = self.load(&keys).await?;
        let author = self.signer.public_key();
        let authored = author_batch(&records, self.writer, author, edit)?;
        let operation = to_encrypted_operation(
            &keys,
            &self.signer,
            self.container,
            authored,
            self.writer_attestation.clone(),
        )?;
        if !self.parking.known(&operation, operation.header.extensions.persona)? {
            return Err(ProcessError::Rejected(Reject::new(
                "commons-awaiting-writer", "local machine proof is unavailable",
            )).into());
        }
        if !self.accept(&operation).await? {
            return Err(ReplicaError::PendingHistory(1));
        }
        Ok(operation)
    }

    pub async fn accept(
        &self,
        operation: &Operation<EncryptedCommonsExt>,
    ) -> Result<bool, ProcessError> {
        accept_into(
            &self.store,
            self.container,
            &self.keys,
            &self.parking,
            operation,
        )
        .await
    }

    pub async fn readmit_parked(&self) -> Result<ReadmitReport, MaterializeError> {
        let keys = self.keys.current();
        self.parking
            .readmit(
                &self.store,
                |operation| {
                    let envelope = sealed_header(self.container, operation).ok()?;
                    Some(ParkedHeader {
                        waiting_for_writer: !self.parking.known(operation, operation.header.extensions.persona).ok()?,
                        parents: operation.header.extensions.parents.clone(),
                        epoch_held: keys.contains(&envelope.epoch),
                    })
                },
                async |operation, unpark| match admit_with(
                    &self.store,
                    self.container,
                    keys.clone(),
                    operation,
                    unpark,
                )
                .await
                {
                    Ok(true) => Ok(Readmitted::Inserted),
                    Ok(false) => Ok(Readmitted::Duplicate),
                    Err(ProcessError::Store(error)) => Err(error.into()),
                    Err(_) => Ok(Readmitted::Refused),
                },
            )
            .await
    }

    pub async fn parking_status(&self) -> Result<ParkingStatus, MaterializeError> {
        Ok(self.parking.status(self.store.backend()).await?)
    }

    pub async fn projection(&self) -> Result<CommonsProjection, MaterializeError> {
        self.projection_with_authority(&AllowAllAuthority).await
    }

    pub async fn projection_with_authority<A: CommonsAuthority>(
        &self,
        authority: &A,
    ) -> Result<CommonsProjection, MaterializeError> {
        let records = self.load(&self.keys.current()).await?;
        fold_with_authority(records, self.container, authority)
    }

    pub async fn epoch_report(&self) -> Result<LaneEpochReport, MaterializeError> {
        let mut sealed = BTreeMap::<GroupSecretId, usize>::new();
        for (operation, _) in load_operations(&self.store, self.container).await? {
            let epoch = envelope(&operation)
                .map_err(MaterializeError::Encrypted)?
                .epoch;
            *sealed.entry(epoch).or_default() += 1;
        }
        let keys = self.keys.current();
        let current = keys.current_epoch();
        let needed = current
            .map(|epoch| EpochNeed {
                epoch,
                reason: EpochNeedReason::Current,
            })
            .into_iter()
            .chain(sealed.iter().map(|(epoch, records)| EpochNeed {
                epoch: *epoch,
                reason: EpochNeedReason::EncryptedGraph { records: *records },
            }))
            .collect();
        let releasable = keys
            .epoch_ids()
            .into_iter()
            .filter(|epoch| Some(*epoch) != current && !sealed.contains_key(epoch))
            .collect();
        Ok(LaneEpochReport {
            lane: COMMONS_ENCRYPTED_GRAPH_LANE,
            needed,
            releasable,
        })
    }

    async fn load(
        &self,
        keys: &DataKeyring,
    ) -> Result<Vec<StoredRecord<EncryptedCommonsExt>>, MaterializeError> {
        load_records(&self.store, self.container, |operation| {
            open_record(keys, operation).map_err(MaterializeError::Encrypted)
        })
        .await
    }
}

#[cfg(test)]
#[path = "encrypted/tests.rs"]
mod tests;
