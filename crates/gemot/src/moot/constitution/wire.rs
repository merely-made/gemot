use identity::Ed25519Keypair;
use p2panda_core::cbor::{decode_cbor_strict, encode_cbor};
use p2panda_core::operation::validate_operation;
use p2panda_core::{Body, Hash, Header, Operation};
use serde::{Deserialize, Serialize};
use stickleback::{SigningRefusal, WriterKey, header_by};

use super::ConstitutionEvent;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstitutionExt {
    pub moot_id: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConstitutionWireError {
    #[error("constitution operation has no body")]
    MissingBody,
    #[error("constitution operation body is malformed")]
    Malformed,
}

pub fn to_operation(
    keypair: &Ed25519Keypair,
    moot_id: [u8; 32],
    event: &ConstitutionEvent,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
) -> Operation<ConstitutionExt> {
    to_operation_seed(keypair.to_seed(), moot_id, event, seq_num, backlink)
}

pub fn to_operation_seed(
    signing_seed: [u8; 32],
    moot_id: [u8; 32],
    event: &ConstitutionEvent,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
) -> Operation<ConstitutionExt> {
    to_operation_by(
        &Ed25519Keypair::from_seed(signing_seed),
        moot_id,
        event,
        seq_num,
        backlink,
    )
    .expect("an in-process key signs")
}

pub fn to_operation_by(
    key: &dyn WriterKey,
    moot_id: [u8; 32],
    event: &ConstitutionEvent,
    seq_num: u32,
    backlink: Option<[u8; 32]>,
) -> Result<Operation<ConstitutionExt>, SigningRefusal> {
    let bytes = encode_cbor(event).expect("a constitution event always CBOR-encodes");
    let body = Body::from_bytes(&bytes);
    let builder = Header::builder()
        .body(&bytes)
        .seq_num(seq_num)
        .backlink(backlink.map(Hash::from));
    let header = header_by(key, builder, ConstitutionExt { moot_id })?;
    let hash = header.hash();
    Ok(Operation {
        hash,
        header,
        body: Some(body),
    })
}

pub fn from_operation(
    operation: &Operation<ConstitutionExt>,
) -> Result<ConstitutionEvent, ConstitutionWireError> {
    let body = operation
        .body
        .as_ref()
        .ok_or(ConstitutionWireError::MissingBody)?;
    decode_cbor_strict(body.to_bytes().as_slice()).map_err(|_| ConstitutionWireError::Malformed)
}

pub fn verify(operation: &Operation<ConstitutionExt>) -> bool {
    validate_operation(operation).is_ok() && operation.hash == operation.header.hash()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::moot::constitution::ConstitutionRules;
    use identity::{IdentityProvider, InMemoryProvider};

    #[test]
    fn event_round_trips_and_binds_its_moot() {
        let keypair = InMemoryProvider::from_seed([1; 32])
            .derive_keypair(b"constitution-wire")
            .unwrap();
        let moot_id = [0x63; 32];
        let founder = keypair.public_key().to_bytes();
        let event = ConstitutionEvent::genesis(
            moot_id,
            founder,
            None,
            None,
            ConstitutionRules::founder_only(founder),
            1,
        );
        let operation = to_operation(&keypair, moot_id, &event, 0, None);
        assert_eq!(from_operation(&operation).unwrap(), event);
        assert!(verify(&operation));

        let elsewhere = to_operation(&keypair, [9; 32], &event, 0, None);
        assert_ne!(operation.header.encode(), elsewhere.header.encode());
        let mut replayed = operation.header.encode();
        *replayed.last_mut().unwrap() ^= 0xff;
        assert!(Header::<ConstitutionExt>::decode(&replayed).is_err());

        let mut tampered = to_operation(&keypair, moot_id, &event, 0, None);
        tampered.body = Some(Body::from_bytes(b"different constitution"));
        assert!(!verify(&tampered));
    }
}
