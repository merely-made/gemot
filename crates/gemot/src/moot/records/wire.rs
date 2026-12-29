use identity::Ed25519Keypair;
use insigne::DerivedKeyAttestation;
use p2panda_core::cbor::{decode_cbor_strict, encode_cbor};
use p2panda_core::operation::Builder;
use p2panda_core::operation::validate_operation;
use p2panda_core::prune::PruneFlag;
use p2panda_core::{Body, Hash, Header, Operation, SigningKey};
use serde::{Deserialize, Serialize};
use stickleback::{SigningRefusal, WriterBindingError, sign_elsewhere, stable_writer_subject};

use super::retention::RetentionCheckpoint;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MootLogId {
    Events,
    Checkpoints,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MootExt {
    pub moot_id: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_attestation: Option<DerivedKeyAttestation>,
    #[serde(
        rename = "p",
        skip_serializing_if = "PruneFlag::is_not_set",
        default = "PruneFlag::default"
    )]
    pub prune_flag: PruneFlag,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MootEvent {
    Declared {
        name: String,
        charter: String,
        at_ms: u64,
    },
    Joined { name: String, at_ms: u64 },
    Shared {
        manifest_id: [u8; 32],
        schema_id: String,
        title: String,
        at_ms: u64,
    },
    Withdrawn { target_share: [u8; 32], at_ms: u64 },
    Collection {
        event: super::collection::CollectionEvent,
    },
    Workflow {
        event: super::super::workflow::WorkflowEvent,
    },
    RetentionCheckpoint {
        checkpoint: Box<RetentionCheckpoint>,
    },
    HistoryPruned { checkpoint: [u8; 32], at_ms: u64 },
}

impl MootEvent {
    pub(crate) fn log_id(&self) -> MootLogId {
        match self {
            Self::RetentionCheckpoint { .. } => MootLogId::Checkpoints,
            _ => MootLogId::Events,
        }
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("record needs its place directory or has contradictory writer proofs")]
    WriterProof,
    #[error("moot operation has no body")]
    MissingBody,
    #[error("moot operation body is not a MootEvent")]
    Malformed,
    #[error(transparent)]
    Writer(#[from] WriterBindingError),
}

pub fn object_identity_salt(moot_id: [u8; 32]) -> Vec<u8> {
    let mut salt = Vec::with_capacity(55);
    salt.extend_from_slice(b"mere.gemot.objects.v1/");
    salt.extend_from_slice(&moot_id);
    salt
}

pub fn stable_author(operation: &Operation<MootExt>) -> Result<[u8; 32], WireError> {
    if operation.header.extensions.persona.is_some() {
        return Err(WireError::WriterProof);
    }
    Ok(stable_writer_subject(
        *operation.header.verifying_key.as_bytes(),
        operation.header.extensions.author_attestation.as_ref(),
        &object_identity_salt(operation.header.extensions.moot_id),
    )?)
}

/// Reconstruct a stored record's attribution, not permission for a new edit.
pub(in crate::moot) fn attributed(
    op: &Operation<MootExt>,
    proof: Option<&super::super::directory::Presentation>,
) -> Result<[u8; 32], WireError> {
    let ext = &op.header.extensions;
    match (ext.persona, proof) {
        (None, None) => stable_author(op),
        (Some(named), Some(proof)) if ext.author_attestation.is_none()
            && proof.binds(ext.moot_id, named, *op.header.verifying_key.as_bytes()) => Ok(named),
        _ => Err(WireError::WriterProof),
    }
}

pub(super) fn listed_operation(
    writer: &stickleback::Writer,
    moot: [u8; 32],
    event: &MootEvent,
    seq: u32,
    backlink: Option<[u8; 32]>,
) -> Result<Operation<MootExt>, SigningRefusal> {
    let named = writer.persona().ok_or(SigningRefusal::InvalidWriter)?;
    event_operation(moot, event, seq, backlink, None, false, |builder, mut ext| {
        ext.persona = Some(named);
        writer.header(builder, ext)
    })
}

pub fn to_operation(
    keypair: &Ed25519Keypair,
    moot_id: [u8; 32],
    event: &MootEvent,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
) -> Operation<MootExt> {
    to_operation_seed(keypair.to_seed(), moot_id, event, seq_num, backlink)
}

pub fn to_prune_operation(
    keypair: &Ed25519Keypair,
    moot_id: [u8; 32],
    checkpoint: [u8; 32],
    at_ms: u64,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
) -> Operation<MootExt> {
    to_prune_operation_seed(
        keypair.to_seed(),
        moot_id,
        checkpoint,
        at_ms,
        seq_num,
        backlink,
    )
}

pub fn to_prune_operation_seed(
    signing_seed: [u8; 32],
    moot_id: [u8; 32],
    checkpoint: [u8; 32],
    at_ms: u64,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
) -> Operation<MootExt> {
    to_operation_seed_with_prune(
        signing_seed,
        moot_id,
        &MootEvent::HistoryPruned { checkpoint, at_ms },
        seq_num,
        backlink,
        None,
        true,
    )
}

pub fn to_operation_seed(
    signing_seed: [u8; 32],
    moot_id: [u8; 32],
    event: &MootEvent,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
) -> Operation<MootExt> {
    to_operation_seed_with_attestation(signing_seed, moot_id, event, seq_num, backlink, None)
}

pub fn to_operation_seed_with_attestation(
    signing_seed: [u8; 32],
    moot_id: [u8; 32],
    event: &MootEvent,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
    author_attestation: Option<DerivedKeyAttestation>,
) -> Operation<MootExt> {
    to_operation_seed_with_prune(
        signing_seed,
        moot_id,
        event,
        seq_num,
        backlink,
        author_attestation,
        false,
    )
}

fn to_operation_seed_with_prune(
    signing_seed: [u8; 32],
    moot_id: [u8; 32],
    event: &MootEvent,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
    author_attestation: Option<DerivedKeyAttestation>,
    prune: bool,
) -> Operation<MootExt> {
    let signing_key = SigningKey::from_bytes(&signing_seed);
    event_operation(
        moot_id,
        event,
        seq_num,
        backlink,
        author_attestation,
        prune,
        |builder, extensions| Ok(builder.build(&signing_key, extensions)),
    )
    .expect("an in-process key signs")
}

pub fn to_operation_signed(
    writer: [u8; 32],
    sign: impl Fn(&[u8]) -> Result<[u8; 64], String>,
    moot_id: [u8; 32],
    event: &MootEvent,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
    author_attestation: Option<DerivedKeyAttestation>,
) -> Result<Operation<MootExt>, SigningRefusal> {
    event_operation(
        moot_id,
        event,
        seq_num,
        backlink,
        author_attestation,
        false,
        |builder, extensions| sign_elsewhere(builder, extensions, writer, sign),
    )
}

fn event_operation(
    moot_id: [u8; 32],
    event: &MootEvent,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
    author_attestation: Option<DerivedKeyAttestation>,
    prune: bool,
    build: impl FnOnce(Builder<MootExt>, MootExt) -> Result<Header<MootExt>, SigningRefusal>,
) -> Result<Operation<MootExt>, SigningRefusal> {
    let body_bytes = encode_cbor(event).expect("a MootEvent always CBOR-encodes");
    let body = Body::from_bytes(&body_bytes);
    let header = build(
        Header::builder()
            .body(&body_bytes)
            .seq_num(seq_num)
            .backlink(backlink.map(Hash::from)),
        MootExt {
            moot_id,
            persona: None,
            author_attestation,
            prune_flag: PruneFlag::new(prune),
        },
    )?;
    let hash = header.hash();
    Ok(Operation {
        hash,
        header,
        body: Some(body),
    })
}

pub fn from_operation(op: &Operation<MootExt>) -> Result<([u8; 32], MootEvent), WireError> {
    let body = op.body.as_ref().ok_or(WireError::MissingBody)?;
    let event: MootEvent =
        decode_cbor_strict(body.to_bytes().as_slice()).map_err(|_| WireError::Malformed)?;
    if let MootEvent::Workflow { event } = &event {
        event
            .validate(op.header.extensions.moot_id)
            .map_err(|_| WireError::Malformed)?;
    }
    if let MootEvent::RetentionCheckpoint { checkpoint } = &event {
        if checkpoint
            .snapshot
            .roster
            .workflow
            .iter()
            .any(|f| !f.verified_for(op.header.extensions.moot_id))
        {
            return Err(WireError::Malformed);
        }
    }
    Ok((op.header.extensions.moot_id, event))
}

pub fn verify(operation: &Operation<MootExt>) -> bool {
    validate_operation(operation).is_ok() && operation.hash == operation.header.hash()
        && Header::<MootExt>::decode(&operation.header.encode())
            .is_ok_and(|signed| signed.extensions == operation.header.extensions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use identity::{IdentityProvider, InMemoryProvider};
    use p2panda_core::cbor::decode_cbor;

    const MOOT: [u8; 32] = [0x6d; 32];

    fn keypair(seed: u8) -> Ed25519Keypair {
        InMemoryProvider::from_seed([seed; 32])
            .derive_keypair(b"moot-wire")
            .unwrap()
    }

    fn declared() -> MootEvent {
        MootEvent::Declared {
            name: "printing circle".to_string(),
            charter: "we share what we set in type".to_string(),
            at_ms: 42,
        }
    }

    #[test]
    fn an_event_round_trips_through_an_operation() {
        let kp = keypair(7);
        let event = declared();
        let op = to_operation(&kp, MOOT, &event, 0, None);
        let (moot_id, decoded) = from_operation(&op).expect("decode");
        assert_eq!(moot_id, MOOT);
        assert_eq!(decoded, event);
        assert!(verify(&op));
    }

    #[test]
    fn raw_seed_and_identity_keypair_produce_the_same_operation() {
        let kp = keypair(8);
        let event = declared();
        assert_eq!(
            to_operation(&kp, MOOT, &event, 0, None),
            to_operation_seed(kp.to_seed(), MOOT, &event, 0, None)
        );
    }

    #[test]
    fn absent_attestation_keeps_the_legacy_extension_encoding() {
        #[derive(Serialize, Deserialize)]
        struct LegacyMootExt {
            moot_id: [u8; 32],
            #[serde(
                rename = "p",
                skip_serializing_if = "PruneFlag::is_not_set",
                default = "PruneFlag::default"
            )]
            prune_flag: PruneFlag,
        }

        let legacy = LegacyMootExt {
            moot_id: MOOT,
            prune_flag: PruneFlag::default(),
        };
        let current = MootExt {
            moot_id: MOOT,
            persona: None,
            author_attestation: None,
            prune_flag: PruneFlag::default(),
        };
        let legacy_bytes = encode_cbor(&legacy).unwrap();
        assert_eq!(encode_cbor(&current).unwrap(), legacy_bytes);
        let decoded: MootExt = decode_cbor(legacy_bytes.as_slice()).unwrap();
        assert_eq!(decoded, current);

        let identity = InMemoryProvider::from_seed([0x41; 32]);
        let attested = MootExt {
            moot_id: MOOT,
            persona: None,
            author_attestation: Some(
                identity
                    .attest_derived_key(&object_identity_salt(MOOT))
                    .unwrap(),
            ),
            prune_flag: PruneFlag::default(),
        };
        let attested_bytes = encode_cbor(&attested).unwrap();
        let legacy_reader: LegacyMootExt = decode_cbor(attested_bytes.as_slice()).unwrap();
        assert_eq!(legacy_reader.moot_id, MOOT);
        assert!(legacy_reader.prune_flag.is_not_set());
    }

    #[test]
    fn attested_derived_signer_resolves_to_its_stable_root() {
        let identity = InMemoryProvider::from_seed([0x31; 32]);
        let salt = object_identity_salt(MOOT);
        let derived = identity.derive_keypair(&salt).unwrap();
        let operation = to_operation_seed_with_attestation(
            derived.to_seed(),
            MOOT,
            &MootEvent::Shared {
                manifest_id: [0xaa; 32],
                schema_id: "fleece.snapshot/v1".into(),
                title: "attested page".into(),
                at_ms: 7,
            },
            0,
            None,
            Some(identity.attest_derived_key(&salt).unwrap()),
        );

        assert_ne!(
            operation.header.verifying_key.as_bytes(),
            &identity.master_public_key().to_bytes()
        );
        assert_eq!(
            stable_author(&operation).unwrap(),
            identity.master_public_key().to_bytes()
        );
    }

    #[test]
    fn tampering_the_moot_id_breaks_verification() {
        let kp = keypair(7);
        let op = to_operation(&kp, MOOT, &declared(), 0, None);
        let elsewhere = to_operation(&kp, [0xff; 32], &declared(), 0, None);
        assert_ne!(op.header.encode(), elsewhere.header.encode());
        let mut replayed = op.header.encode();
        *replayed.last_mut().unwrap() ^= 0xff;
        assert!(
            Header::<MootExt>::decode(&replayed).is_err(),
            "the moot id is signed; cross-moot replay fails"
        );
    }

    #[test]
    fn the_per_author_log_validates_under_p2panda() {
        use p2panda_core::operation::{validate_backlink, validate_header};
        let kp = keypair(7);
        let op0 = to_operation(&kp, MOOT, &declared(), 0, None);
        let join = MootEvent::Joined {
            name: "mark".to_string(),
            at_ms: 50,
        };
        let op1 = to_operation(&kp, MOOT, &join, 1, Some(*op0.hash.as_bytes()));
        assert!(validate_header(&op0.header).is_ok());
        assert!(validate_header(&op1.header).is_ok());
        assert!(validate_backlink(&op0.header, &op1.header).is_ok());
    }

    #[test]
    fn withdrawal_round_trips_and_keeps_its_signed_author_binding() {
        let identity = InMemoryProvider::from_seed([0x52; 32]);
        let salt = object_identity_salt(MOOT);
        let derived = identity.derive_keypair(&salt).unwrap();
        let operation = to_operation_seed_with_attestation(
            derived.to_seed(),
            MOOT,
            &MootEvent::Withdrawn {
                target_share: [0xaa; 32],
                at_ms: 9,
            },
            0,
            None,
            Some(identity.attest_derived_key(&salt).unwrap()),
        );
        let (_, event) = from_operation(&operation).unwrap();
        assert_eq!(
            event,
            MootEvent::Withdrawn {
                target_share: [0xaa; 32],
                at_ms: 9,
            }
        );
        assert_eq!(
            stable_author(&operation).unwrap(),
            identity.master_public_key().to_bytes()
        );
        assert!(verify(&operation));
    }

    #[test]
    fn collection_round_trips_and_keeps_its_stable_author() {
        use super::super::collection::{CollectionEvent, CollectionId};
        let identity = InMemoryProvider::from_seed([0x53; 32]);
        let salt = object_identity_salt(MOOT);
        let derived = identity.derive_keypair(&salt).unwrap();
        let event = MootEvent::Collection {
            event: CollectionEvent::Declared {
                collection_id: CollectionId([7; 32]),
                name: "field notes".into(),
                fork: None,
                continues: None,
                at_ms: 12,
            },
        };
        let operation = to_operation_seed_with_attestation(
            derived.to_seed(),
            MOOT,
            &event,
            0,
            None,
            Some(identity.attest_derived_key(&salt).unwrap()),
        );
        assert_eq!(from_operation(&operation).unwrap().1, event);
        assert_eq!(
            stable_author(&operation).unwrap(),
            identity.master_public_key().to_bytes()
        );
        assert!(verify(&operation));
    }
}
