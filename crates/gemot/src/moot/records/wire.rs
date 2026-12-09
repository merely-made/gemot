// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Moot operation-wire bridge — object events as signed p2panda operations.
//!
//! Mirrors the standing and mesh wires: a [`MootEvent`] rides the synced
//! event-DAG as a signed `Operation<MootExt>`; the moot id is the signed
//! addressing extension, so an event for one moot cannot replay into
//! another; the author signs at its per-author log position, forming a
//! valid p2panda log space sync reconciles.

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

/// Separate logs keep checkpoint authority available after event pruning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MootLogId {
    Events,
    Checkpoints,
}

/// The signed addressing extension on a moot operation: which moot the
/// event belongs to.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MootExt {
    pub moot_id: [u8; 32],
    /// Master-signed binding when the operation uses a Moot-derived Personae
    /// key. An absent attestation means the signer is the stable identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_attestation: Option<DerivedKeyAttestation>,
    /// Upstream-compatible signal that this operation retires its event prefix.
    #[serde(
        rename = "p",
        skip_serializing_if = "PruneFlag::is_not_set",
        default = "PruneFlag::default"
    )]
    pub prune_flag: PruneFlag,
}

/// A moot object event — the records the roster folds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MootEvent {
    /// The founding statement. Competing declarations resolve
    /// deterministically in the fold (lowest declaring-op hash wins).
    Declared {
        name: String,
        charter: String,
        at_ms: u64,
    },
    /// A member announcing themselves; the author key is the identity,
    /// `name` is a display label. First join per author wins.
    Joined { name: String, at_ms: u64 },
    /// An codicil reference shared into the moot's fauna: the manifest id
    /// (CID) plus what it claims to be. Blob transfer is a later milestone;
    /// the reference is the hand-off.
    Shared {
        manifest_id: [u8; 32],
        schema_id: String,
        title: String,
        at_ms: u64,
    },
    /// A contributor's withdrawal of one of their own `Shared` operations.
    /// The target is the original signed operation hash, so withdrawing one
    /// contribution does not withdraw another contribution to the same
    /// manifest.
    Withdrawn { target_share: [u8; 32], at_ms: u64 },
    /// Collection history retains contribution references rather than payloads.
    Collection {
        event: super::collection::CollectionEvent,
    },
    /// Governed directory and agreed-work records on the objects lane.
    Workflow {
        event: super::super::workflow::WorkflowEvent,
    },
    /// Constitution-authorized current state and retained event frontiers.
    RetentionCheckpoint {
        checkpoint: Box<RetentionCheckpoint>,
    },
    /// An author's event-log prune point. Its checkpoint remains in the
    /// separate checkpoint log.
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

/// A malformed moot operation.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("moot operation has no body")]
    MissingBody,
    #[error("moot operation body is not a MootEvent")]
    Malformed,
    #[error(transparent)]
    Writer(#[from] WriterBindingError),
}

/// Domain-separated salt for one Moot's derived object-lane signing key.
pub fn object_identity_salt(moot_id: [u8; 32]) -> Vec<u8> {
    let mut salt = Vec::with_capacity(55);
    salt.extend_from_slice(b"mere.gemot.objects.v1/");
    salt.extend_from_slice(&moot_id);
    salt
}

/// Resolve an operation signer to the stable Personae root used by Moot
/// projection and authorization.
pub fn stable_author(operation: &Operation<MootExt>) -> Result<[u8; 32], WireError> {
    Ok(stable_writer_subject(
        *operation.header.verifying_key.as_bytes(),
        operation.header.extensions.author_attestation.as_ref(),
        &object_identity_salt(operation.header.extensions.moot_id),
    )?)
}

/// Sign a [`MootEvent`] into an operation on `moot_id`'s event-DAG at the
/// author's per-author log position (`0` / `None` for a first event).
pub fn to_operation(
    keypair: &Ed25519Keypair,
    moot_id: [u8; 32],
    event: &MootEvent,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
) -> Operation<MootExt> {
    to_operation_seed(keypair.to_seed(), moot_id, event, seq_num, backlink)
}

/// Sign a `HistoryPruned` event with p2panda's prune flag set.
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

/// Provider-neutral form of [`to_prune_operation`].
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

/// Provider-neutral form of [`to_operation`]. Personae and other external
/// identity providers can supply a protocol-scoped Ed25519 seed without
/// depending on Mere's identity crate.
pub fn to_operation_seed(
    signing_seed: [u8; 32],
    moot_id: [u8; 32],
    event: &MootEvent,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
) -> Operation<MootExt> {
    to_operation_seed_with_attestation(signing_seed, moot_id, event, seq_num, backlink, None)
}

/// Sign a Moot event under a derived key certified by its stable Personae
/// root.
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

/// Sign a Moot event as `writer`, whose key `sign` reaches wherever it is
/// held (dramatis persona document D92).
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
    // p2panda 0.7.1 made the header's CBOR cache, size and digest private
    // and folded signing into the builder: `build` encodes, signs and
    // caches the digest in one step, so the struct-literal + `sign` pair
    // has no equivalent. `body` sets payload_size and payload_hash.
    let header = build(
        Header::builder()
            .body(&body_bytes)
            .seq_num(seq_num)
            .backlink(backlink.map(Hash::from)),
        MootExt {
            moot_id,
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

/// Decode the moot id + event from an operation. Does *not* check the
/// signature — call [`verify`] for that.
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

/// Verify the signed header and body commitment.
///
/// The signature itself is no longer re-checked and no longer can be: p2panda
/// 0.7.1 verifies it inside `Header::decode` and made `Header::verify`
/// test-only, so any `Operation` that exists was either decoded (verified) or
/// built locally by the builder (signed). What stays live here is the rest —
/// the payload hash and size against the actual body, the log's seq_num and
/// backlink rules, and the cached digest against the header.
pub fn verify(operation: &Operation<MootExt>) -> bool {
    validate_operation(operation).is_ok() && operation.hash == operation.header.hash()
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
        // The moot id is signed, but in-memory tampering no longer shows up:
        // p2panda 0.7.1 re-encodes a header from the CBOR cache it decoded, so
        // mutating `extensions` cannot change what was signed. The claim is
        // therefore tested on the bytes — a different moot id signs to
        // different header bytes, and corrupting the encoded extension region
        // (which `encode_header` appends last) makes the header fail to decode.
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
