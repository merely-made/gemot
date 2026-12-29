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

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MootGroupExt {
    pub moot_id: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commitment: Option<MembershipCommitment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipCommitment {
    pub purpose: String,
    pub digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipCommitmentRequest {
    pub moot_id: [u8; 32],
    pub manager: [u8; 32],
    pub auth_heads: Vec<[u8; 32]>,
    pub action: MootMembershipAction,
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

#[derive(Debug, thiserror::Error)]
pub enum MootGroupWireError {
    #[error("membership operation has no body")]
    MissingBody,
    #[error("membership commitment requires a purpose and removal or loss of write")]
    InvalidCommitment,
    #[error("membership operation body is malformed")]
    Malformed,
    #[error("membership author attestation is invalid: {0}")]
    InvalidAttestation(CheckFault),
    #[error("membership author attestation does not bind the operation signer")]
    AttestationMismatch,
    #[error("membership author attestation contains an invalid public key")]
    InvalidIdentity,
    #[error("membership requires the place machine directory")]
    NeedsDirectory,
    #[error("membership names both an attestation and a listed writer")]
    AmbiguousAuthor,
}

pub fn membership_identity_salt(moot_id: [u8; 32]) -> Vec<u8> {
    let mut salt = Vec::with_capacity(58);
    salt.extend_from_slice(b"mere.gemot.membership.v1/");
    salt.extend_from_slice(&moot_id);
    salt
}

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
            persona: None,
        },
        record,
        seq_num,
        backlink,
        |builder, extensions| Ok(builder.build(&signing_key, extensions)),
    )
    .expect("an in-process key signs")
}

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
            persona: None,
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

pub fn to_group_operation(
    operation: &Operation<MootGroupExt>,
) -> Result<MootGroupOperation, MootGroupWireError> {
    if operation.header.extensions.persona.is_some() {
        return Err(MootGroupWireError::NeedsDirectory);
    }
    admitted_change(operation)
}

/// For the membership store only. Named operations passed both the signature
/// check and the directory at ingress; a later removal does not erase that history.
pub(super) fn admitted_change(
    operation: &Operation<MootGroupExt>,
) -> Result<MootGroupOperation, MootGroupWireError> {
    let record = from_operation(operation)?;
    let author = match operation.header.extensions.persona {
        Some(_) if record.author_attestation.is_some() => return Err(MootGroupWireError::AmbiguousAuthor),
        Some(persona) => persona,
        None => stable_author(operation, record.author_attestation.as_ref())?,
    };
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
