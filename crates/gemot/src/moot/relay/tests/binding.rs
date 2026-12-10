// Copyright 2026 Mark Alan Boykin
// SPDX-License-Identifier: MPL-2.0

//! Version 2 bindings (dramatis persona document D108): a device carrier is
//! bound to its pool and enrollment by the owner's signature; version 1
//! records, which named a derived key by attestation, are refused.

use super::*;
use insigne::DerivedKeyAttestation;
use p2panda_core::cbor::{decode_cbor_strict, encode_cbor};
use serde::Serialize;

/// A contribution as version 1 wrote it.
#[derive(Serialize)]
struct ContributionV1 {
    device: [u8; 32],
    service_key: [u8; 32],
    device_attestation: DerivedKeyAttestation,
    max_bytes: u64,
    bytes_per_second: u64,
    max_sessions: u32,
    not_before_ms: u64,
    expires_at_ms: u64,
}
#[derive(Serialize)]
enum EventV1 {
    Contribute(ContributionV1),
}
#[derive(Serialize)]
struct RecordV1 {
    moot: [u8; 32],
    event: EventV1,
    attestation: DerivedKeyAttestation,
    policy_revision: [u8; 32],
}
/// A control peer as version 1 wrote it.
#[derive(Serialize)]
struct ControlPeerV1 {
    device: [u8; 32],
    attestation: DerivedKeyAttestation,
}

fn bound(owner: u8, pool: [u8; 32], key: [u8; 32]) -> PoolContribution {
    PoolContribution::bind(
        &identity(owner),
        pool,
        DEVICE_A,
        key,
        65_536,
        65_536,
        2,
        0,
        60_000,
    )
    .unwrap()
}

#[tokio::test]
async fn a_version_1_contribution_is_refused_and_a_version_2_one_verifies() {
    let (pool, _) = fixture().await;
    target(&pool).await;
    let owner = identity(2);
    let old_salt = [b"gemot/relay/device/v1/".as_slice(), &POOL, &DEVICE_A].concat();
    let event = PoolEvent::Contribute(bound(2, POOL, service_key(2)));
    let salt = record_salt(POOL, &event);
    let v1 = RecordV1 {
        moot: pool.config.moot.0,
        event: EventV1::Contribute(ContributionV1 {
            device: DEVICE_A,
            service_key: owner.derived_public_key(&old_salt).unwrap().to_bytes(),
            device_attestation: owner.attest_derived_key(&old_salt).unwrap(),
            max_bytes: 65_536,
            bytes_per_second: 65_536,
            max_sessions: 2,
            not_before_ms: 0,
            expires_at_ms: 60_000,
        }),
        attestation: owner.attest_derived_key(&salt).unwrap(),
        policy_revision: pool.config.revision,
    };
    let plain = encode_cbor(&v1).unwrap();
    assert!(matches!(
        pool.author_plain(&owner, &salt, &plain, 2).await,
        Err(PoolError::Invalid)
    ));
    assert!(pool.view(3).await.unwrap().contribution(DEVICE_A).is_none());

    pool.author(&owner, event, 2).await.unwrap();
    let view = pool.view(3).await.unwrap();
    let held = view.contribution(DEVICE_A).unwrap();
    assert_eq!(held.version, BINDING_VERSION);
    assert_eq!(held.service_key, service_key(2));
    assert_eq!(held.owner(POOL).unwrap(), root(2));
}

#[tokio::test]
async fn a_binding_for_another_owner_key_pool_or_version_is_refused() {
    let (pool, _) = fixture().await;
    target(&pool).await;
    // Signed by persona 3, carried in persona 2's record.
    let foreign = bound(3, POOL, service_key(2));
    // Signed for one carrier, naming another.
    let mut swapped = bound(2, POOL, service_key(2));
    swapped.service_key = service_key(3);
    // Signed for another pool.
    let elsewhere = bound(2, [99; 32], service_key(2));
    // A valid binding claiming version 1.
    let mut downgraded = bound(2, POOL, service_key(2));
    downgraded.version = 1;
    // A signature cut short.
    let mut short = bound(2, POOL, service_key(2));
    short.binding.signature.pop();
    for refused in [foreign, swapped, elsewhere, downgraded, short] {
        assert!(matches!(
            pool.author(&identity(2), PoolEvent::Contribute(refused), 2)
                .await,
            Err(PoolError::Invalid)
        ));
    }
    assert_eq!(pool.operations().await.unwrap().len(), 1);
}

#[test]
fn a_version_1_control_peer_is_refused_and_a_version_2_one_binds_its_carrier() {
    let owner = identity(2);
    let old_salt = [b"gemot/relay/control/v1/".as_slice(), &POOL, &DEVICE_A].concat();
    let v1 = encode_cbor(&ControlPeerV1 {
        device: DEVICE_A,
        attestation: owner.attest_derived_key(&old_salt).unwrap(),
    })
    .unwrap();
    assert!(decode_cbor_strict::<ControlPeer, _>(v1.as_slice()).is_err());

    let key = carrier(2, PoolCarrier::Control).public_key().to_bytes();
    let peer = ControlPeer::bind(&owner, POOL, DEVICE_A, key).unwrap();
    let wire = encode_cbor(&peer).unwrap();
    let read: ControlPeer = decode_cbor_strict(wire.as_slice()).unwrap();
    assert_eq!(read.binding(POOL).unwrap(), (key, root(2)));
    assert!(read.binding([99; 32]).is_err());
    let mut swapped = read.clone();
    swapped.carrier = service_key(2);
    assert!(swapped.binding(POOL).is_err());
    let mut moved = read.clone();
    moved.device = DEVICE_B;
    assert!(moved.binding(POOL).is_err());
    let mut downgraded = read;
    downgraded.version = 1;
    assert!(downgraded.binding(POOL).is_err());
}

#[test]
fn a_pool_carriers_are_three_plain_labels_and_three_keys() {
    let labels: Vec<_> = [PoolCarrier::Service, PoolCarrier::Control, PoolCarrier::Outbound]
        .map(|role| role.label(POOL))
        .into();
    let pool_hex = "29".repeat(32);
    assert_eq!(labels[0], format!("gemot-relay-{pool_hex}-service"));
    assert_eq!(labels[1], format!("gemot-relay-{pool_hex}-control"));
    assert_eq!(labels[2], format!("gemot-relay-{pool_hex}-outbound"));
    for label in &labels {
        assert!(
            label
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        );
    }
    let keys = [PoolCarrier::Service, PoolCarrier::Control, PoolCarrier::Outbound]
        .map(|role| carrier(2, role).public_key().to_bytes());
    assert!(keys[0] != keys[1] && keys[1] != keys[2] && keys[0] != keys[2]);
    // Another persona on the same machine holds other carriers for the pool.
    let keys_of = identity::InMemoryDeviceKeys::from_seed([2; 32]);
    let other = PoolCarrier::Service
        .keypair(&keys_of, identity::PersonaId::for_master(&root(3)), POOL)
        .unwrap();
    assert_ne!(other.public_key().to_bytes(), keys[0]);
}
