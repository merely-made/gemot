// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Signed p2panda wire form for Moot membership changes.
//!
//! The durable grammar is owned by Gemot. It translates into
//! `p2panda-auth` at materialization time, so the upstream CRDT's internal
//! serde representation is not part of the Moot protocol.

use identity::AttestationKeys;
use identity::IdentityError;
use insigne::CheckFault;
use insigne::DerivedKeyAttestation;
use p2panda_auth::group::{GroupAction, GroupMember};
use p2panda_auth::{Access, AccessLevel};
use p2panda_core::cbor::{decode_cbor_strict, encode_cbor};
use p2panda_core::operation::Builder;
use p2panda_core::{Body, Hash, Header, Operation, SigningKey};
use serde::{Deserialize, Serialize};
use stickleback::{SigningRefusal, sign_elsewhere};

use super::{
    MootGroupHandle, MootGroupOperation, MootGroupOperationId, MootMembershipAction,
    MootMembershipRecord,
};

/// Signed address of one Moot membership operation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MootGroupExt {
    /// Moot whose membership graph carries the operation.
    pub moot_id: [u8; 32],
    /// Optional application evidence bound by the very same membership signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commitment: Option<MembershipCommitment>,
}

/// Domain-tagged digest of application evidence. The consuming application
/// defines the canonical preimage and checks both fields before using it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipCommitment {
    /// Protocol and version identifying the evidence.
    pub purpose: String,
    /// Digest of that protocol's evidence, not an independent grant.
    pub digest: [u8; 32],
}

/// Unsigned handoff from an application to a Gemot manager. Contains only
/// a digest of the application data. This is not a grant or a membership op.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipCommitmentRequest {
    /// Group being managed.
    pub moot_id: [u8; 32],
    /// Expected approving Personae root.
    pub manager: [u8; 32],
    /// Exact observed membership revision, in snapshot order.
    pub auth_heads: Vec<[u8; 32]>,
    /// Removal or demotion which takes away Write.
    pub action: MootMembershipAction,
    /// Evidence the manager agrees to include in the membership signature.
    pub commitment: MembershipCommitment,
}

impl MootGroupExt {
    pub(super) fn validate(&self, action: &MootMembershipAction) -> Result<(), MootGroupWireError> {
        use super::MootAccessLevel::{Pull, Read};
        let Some(commitment) = &self.commitment else {
            return Ok(());
        };
        if commitment.purpose.trim().is_empty()
            || !matches!(
                action,
                MootMembershipAction::Remove { .. }
                    | MootMembershipAction::Demote {
                        access: Read | Pull,
                        ..
                    }
            )
        {
            return Err(MootGroupWireError::InvalidCommitment);
        }
        Ok(())
    }
}

/// Malformed or falsely attributed membership operation.
#[derive(Debug, thiserror::Error)]
pub enum MootGroupWireError {
    /// Membership operations always carry a body.
    #[error("membership operation has no body")]
    MissingBody,
    /// Commitment lacks a purpose or accompanies an ineligible action.
    #[error("membership commitment requires a purpose and removal or loss of write")]
    InvalidCommitment,
    /// Body is not a Gemot membership record.
    #[error("membership operation body is malformed")]
    Malformed,
    /// Personae attestation does not check for this Moot's membership lane.
    #[error("membership author attestation is invalid: {0}")]
    InvalidAttestation(CheckFault),
    /// Attestation does not bind the operation's signing key.
    #[error("membership author attestation does not bind the operation signer")]
    AttestationMismatch,
    /// Attestation contains an invalid root or derived public key.
    #[error("membership author attestation contains an invalid public key")]
    InvalidIdentity,
}

/// Domain-separated salt for one Moot's derived membership signing key.
pub fn membership_identity_salt(moot_id: [u8; 32]) -> Vec<u8> {
    let mut salt = Vec::with_capacity(58);
    salt.extend_from_slice(b"mere.gemot.membership.v1/");
    salt.extend_from_slice(&moot_id);
    salt
}

/// Sign one membership record at a position in the signer's p2panda log.
pub fn to_operation_seed(
    signing_seed: [u8; 32],
    moot_id: [u8; 32],
    record: &MootMembershipRecord,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
) -> Operation<MootGroupExt> {
    let signing_key = SigningKey::from_bytes(&signing_seed);
    membership_operation(
        MootGroupExt {
            moot_id,
            commitment: None,
        },
        record,
        seq_num,
        backlink,
        |builder, extensions| Ok(builder.build(&signing_key, extensions)),
    )
    .expect("an in-process key signs")
}

/// Sign one membership record as `writer`, whose key `sign` reaches
/// wherever it is held (dramatis persona document D92).
pub fn to_operation_signed(
    writer: [u8; 32],
    sign: impl Fn(&[u8]) -> Result<[u8; 64], String>,
    moot_id: [u8; 32],
    record: &MootMembershipRecord,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
) -> Result<Operation<MootGroupExt>, SigningRefusal> {
    sign_record(
        writer,
        sign,
        MootGroupExt {
            moot_id,
            commitment: None,
        },
        record,
        seq_num,
        backlink,
    )
}

pub(super) fn sign_record(
    writer: [u8; 32],
    sign: impl Fn(&[u8]) -> Result<[u8; 64], String>,
    extensions: MootGroupExt,
    record: &MootMembershipRecord,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
) -> Result<Operation<MootGroupExt>, SigningRefusal> {
    membership_operation(
        extensions,
        record,
        seq_num,
        backlink,
        |builder, extensions| sign_elsewhere(builder, extensions, writer, sign),
    )
}

fn membership_operation(
    extensions: MootGroupExt,
    record: &MootMembershipRecord,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
    build: impl FnOnce(
        Builder<MootGroupExt>,
        MootGroupExt,
    ) -> Result<Header<MootGroupExt>, SigningRefusal>,
) -> Result<Operation<MootGroupExt>, SigningRefusal> {
    let bytes = encode_cbor(record).expect("a membership record always CBOR-encodes");
    let body = Body::from_bytes(&bytes);
    // p2panda 0.7.1 made the header's CBOR cache, size and digest private
    // and folded signing into the builder: `build` encodes, signs and
    // caches the digest in one step, so the struct-literal + `sign` pair
    // has no equivalent. `body` sets payload_size and payload_hash.
    let header = build(
        Header::builder()
            .body(&bytes)
            .seq_num(seq_num)
            .backlink(backlink.map(Hash::from)),
        extensions,
    )?;
    let hash = header.hash();
    Ok(Operation {
        hash,
        header,
        body: Some(body),
    })
}

/// Decode the stable Gemot record without independently checking its signature.
pub fn from_operation(
    operation: &Operation<MootGroupExt>,
) -> Result<MootMembershipRecord, MootGroupWireError> {
    let body = operation
        .body
        .as_ref()
        .ok_or(MootGroupWireError::MissingBody)?;
    let record: MootMembershipRecord = decode_cbor_strict(body.to_bytes().as_slice())
        .map_err(|_| MootGroupWireError::Malformed)?;
    operation.header.extensions.validate(&record.action)?;
    Ok(record)
}

/// Translate a structurally verified wire operation into the p2panda-auth
/// operation consumed by [`super::MootGroup`].
pub fn to_group_operation(
    operation: &Operation<MootGroupExt>,
) -> Result<MootGroupOperation, MootGroupWireError> {
    let record = from_operation(operation)?;
    let author = stable_author(operation, record.author_attestation.as_ref())?;
    Ok(MootGroupOperation {
        id: MootGroupOperationId(*operation.hash.as_bytes()),
        author: MootGroupHandle(author),
        dependencies: record
            .dependencies
            .into_iter()
            .map(MootGroupOperationId)
            .collect(),
        group: MootGroupHandle(operation.header.extensions.moot_id),
        action: to_auth_action(record.action),
    })
}

fn stable_author(
    operation: &Operation<MootGroupExt>,
    attestation: Option<&DerivedKeyAttestation>,
) -> Result<[u8; 32], MootGroupWireError> {
    let signer = *operation.header.verifying_key.as_bytes();
    let Some(attestation) = attestation else {
        return Ok(signer);
    };
    let checked = attestation
        .check(&membership_identity_salt(
            operation.header.extensions.moot_id,
        ))
        .map_err(MootGroupWireError::InvalidAttestation)?;
    let derived = attestation
        .derived_public_key()
        .map_err(identity_error)?
        .to_bytes();
    if derived != signer {
        return Err(MootGroupWireError::AttestationMismatch);
    }
    // The check decoded the master key, so the root is well formed.
    Ok(*checked.master())
}

fn identity_error(_: IdentityError) -> MootGroupWireError {
    MootGroupWireError::InvalidIdentity
}

fn to_auth_action(action: MootMembershipAction) -> GroupAction<MootGroupHandle> {
    match action {
        MootMembershipAction::Create { initial_members } => GroupAction::Create {
            initial_members: initial_members
                .into_iter()
                .map(|member| {
                    (
                        GroupMember::Individual(MootGroupHandle(member.member)),
                        access(member.access),
                    )
                })
                .collect(),
        },
        MootMembershipAction::Add {
            member,
            access: level,
        } => GroupAction::Add {
            member: GroupMember::Individual(MootGroupHandle(member)),
            access: access(level),
        },
        MootMembershipAction::Remove { member } => GroupAction::Remove {
            member: GroupMember::Individual(MootGroupHandle(member)),
        },
        MootMembershipAction::Promote {
            member,
            access: level,
        } => GroupAction::Promote {
            member: GroupMember::Individual(MootGroupHandle(member)),
            access: access(level),
        },
        MootMembershipAction::Demote {
            member,
            access: level,
        } => GroupAction::Demote {
            member: GroupMember::Individual(MootGroupHandle(member)),
            access: access(level),
        },
    }
}

fn access(level: super::MootAccessLevel) -> Access<()> {
    Access {
        conditions: None,
        level: match level {
            super::MootAccessLevel::Pull => AccessLevel::Pull,
            super::MootAccessLevel::Read => AccessLevel::Read,
            super::MootAccessLevel::Write => AccessLevel::Write,
            super::MootAccessLevel::Manage => AccessLevel::Manage,
        },
    }
}
