// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

use super::super::wire::to_operation_seed;
use super::*;
use crate::moot::{MootAccessLevel, MootMember};
use identity::{IdentityProvider, InMemoryProvider};

const MOOT: [u8; 32] = [0x6d; 32];

#[tokio::test]
async fn personae_writer_materializes_as_its_stable_root() {
    let identity = InMemoryProvider::from_seed([1; 32]);
    let root = identity.master_public_key().to_bytes();
    let store = MootGroupStore::in_memory(MOOT);
    store
        .author_for_identity(
            &identity,
            MootMembershipAction::Create {
                initial_members: vec![MootMember {
                    member: root,
                    access: MootAccessLevel::Manage,
                }],
            },
        )
        .await
        .unwrap();

    let snapshot = store.snapshot().await.unwrap();
    assert_eq!(snapshot.members[0].member, root);
    assert_eq!(snapshot.retained_operations, 1);
    assert_eq!(snapshot.pending_operations, 0);
    assert_eq!(snapshot.rejected_operations, 0);
}

#[tokio::test]
async fn attestation_for_another_moot_is_rejected_before_storage() {
    let identity = InMemoryProvider::from_seed([6; 32]);
    let foreign_salt = membership_identity_salt([7; 32]);
    let keypair = identity.derive_keypair(&foreign_salt).unwrap();
    let record = MootMembershipRecord {
        action: MootMembershipAction::Create {
            initial_members: vec![MootMember {
                member: identity.master_public_key().to_bytes(),
                access: MootAccessLevel::Manage,
            }],
        },
        dependencies: Vec::new(),
        author_attestation: Some(identity.attest_derived_key(&foreign_salt).unwrap()),
    };
    let operation = to_operation_seed(keypair.to_seed(), MOOT, &record, 0, None);
    let store = MootGroupStore::in_memory(MOOT);

    assert!(matches!(
        store.accept(&operation).await,
        Err(MootGroupStoreError::Process(_))
    ));
    assert_eq!(store.snapshot().await.unwrap().retained_operations, 0);
}

#[tokio::test]
async fn durable_store_rebuilds_membership_from_signed_operations() {
    let identity = InMemoryProvider::from_seed([2; 32]);
    let root = identity.master_public_key().to_bytes();
    let member = [3; 32];
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("membership.redb");
    {
        let store = MootGroupFileStore::open(&path, MOOT).unwrap();
        store
            .author_for_identity(
                &identity,
                MootMembershipAction::Create {
                    initial_members: vec![MootMember {
                        member: root,
                        access: MootAccessLevel::Manage,
                    }],
                },
            )
            .await
            .unwrap();
        store
            .author_for_identity(
                &identity,
                MootMembershipAction::Add {
                    member,
                    access: MootAccessLevel::Write,
                },
            )
            .await
            .unwrap();
    }

    let reopened = MootGroupFileStore::open(&path, MOOT).unwrap();
    let snapshot = reopened.snapshot().await.unwrap();
    assert_eq!(snapshot.members.len(), 2);
    assert!(snapshot.members.iter().any(|entry| entry.member == member));
    assert_eq!(snapshot.retained_operations, 2);
}

#[tokio::test]
async fn cross_author_dependency_stays_pending_then_materializes() {
    let founder_seed = [3; 32];
    let manager_seed = [4; 32];
    let founder = *SigningKey::from_bytes(&founder_seed)
        .verifying_key()
        .as_bytes();
    let manager = *SigningKey::from_bytes(&manager_seed)
        .verifying_key()
        .as_bytes();
    let newcomer = [5; 32];
    let create_record = MootMembershipRecord {
        action: MootMembershipAction::Create {
            initial_members: vec![
                MootMember {
                    member: founder,
                    access: MootAccessLevel::Manage,
                },
                MootMember {
                    member: manager,
                    access: MootAccessLevel::Manage,
                },
            ],
        },
        dependencies: Vec::new(),
        author_attestation: None,
    };
    let create = to_operation_seed(founder_seed, MOOT, &create_record, 0, None);
    let add_record = MootMembershipRecord {
        action: MootMembershipAction::Add {
            member: newcomer,
            access: MootAccessLevel::Read,
        },
        dependencies: vec![*create.hash.as_bytes()],
        author_attestation: None,
    };
    let add = to_operation_seed(manager_seed, MOOT, &add_record, 0, None);
    let store = MootGroupStore::in_memory(MOOT);

    store.accept(&add).await.unwrap();
    let pending = store.snapshot().await.unwrap();
    assert_eq!(pending.retained_operations, 1);
    assert_eq!(pending.pending_operations, 1);
    assert!(pending.members.is_empty());

    store.accept(&create).await.unwrap();
    let complete = store.snapshot().await.unwrap();
    assert_eq!(complete.pending_operations, 0);
    assert_eq!(complete.members.len(), 3);
    assert!(
        complete
            .members
            .iter()
            .any(|entry| entry.member == newcomer)
    );
}

const MEMBER: [u8; 32] = [7; 32];
const ADMIN: [u8; 32] = [9; 32];

fn commitment() -> MembershipCommitment {
    MembershipCommitment {
        purpose: "application.scope.v1".into(),
        digest: [0x42; 32],
    }
}

fn create_members(admin: [u8; 32], access: MootAccessLevel) -> MootMembershipAction {
    MootMembershipAction::Create {
        initial_members: vec![
            MootMember {
                member: admin,
                access: MootAccessLevel::Manage,
            },
            MootMember {
                member: MEMBER,
                access,
            },
        ],
    }
}

fn admin_key() -> [u8; 32] {
    *SigningKey::from_bytes(&ADMIN).verifying_key().as_bytes()
}

#[tokio::test]
async fn signed_legacy_headers_are_byte_identical_and_still_admit() {
    use p2panda_core::{Body, Header, cbor::encode_cbor};
    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    struct Legacy {
        moot_id: [u8; 32],
    }

    let record = MootMembershipRecord {
        action: create_members(admin_key(), MootAccessLevel::Write),
        dependencies: vec![],
        author_attestation: None,
    };
    let bytes = encode_cbor(&record).unwrap();
    let old = Header::<Legacy>::builder()
        .body(&bytes)
        .build(&SigningKey::from_bytes(&ADMIN), Legacy { moot_id: MOOT });
    let new = to_operation_seed(ADMIN, MOOT, &record, 0, None);
    assert_eq!(new.header.encode(), old.encode());
    let header = Header::<MootGroupExt>::decode(&old.encode()).unwrap();
    assert_eq!(header.extensions.commitment, None);
    assert_eq!(header.encode(), old.encode());
    let store = MootGroupStore::in_memory(MOOT);
    assert!(
        store
            .accept(&Operation {
                hash: old.hash(),
                header,
                body: Some(Body::from_bytes(&bytes))
            })
            .await
            .unwrap()
    );
    assert_eq!(store.snapshot().await.unwrap().members.len(), 2);
}

#[tokio::test]
async fn one_signature_binds_the_removal_and_its_exact_evidence() {
    use p2panda_core::Header;
    let store = MootGroupStore::in_memory(MOOT);
    store
        .author_seed(ADMIN, create_members(admin_key(), MootAccessLevel::Write))
        .await
        .unwrap();
    let removal = store
        .author_seed_with_commitment(
            ADMIN,
            MootMembershipAction::Remove { member: MEMBER },
            commitment(),
        )
        .await
        .unwrap();
    let peer = MootGroupStore::in_memory(MOOT);
    assert_eq!(
        peer.accept_drop_records(&store.drop_records().await.unwrap())
            .await
            .unwrap(),
        2
    );
    assert_eq!(peer.snapshot().await.unwrap().members.len(), 1);
    let group = peer.group().await.unwrap();
    assert!(group.accepts_evidence(removal.hash.as_bytes()));
    assert!(!group.accepts_evidence(removal.header.backlink.unwrap().as_bytes()));
    let received = peer.get(&removal.hash).await.unwrap().unwrap();
    assert_eq!(received.header.extensions.commitment, Some(commitment()));
    assert_eq!(received.header.encode(), removal.header.encode());
    // Altering the encoded purpose must break the signed header itself.
    let mut bytes = removal.header.encode();
    let purpose = commitment().purpose;
    let offset = bytes
        .windows(purpose.len())
        .position(|part| part == purpose.as_bytes())
        .unwrap();
    bytes[offset] ^= 1;
    assert!(Header::<MootGroupExt>::decode(&bytes).is_err());

    // The in-memory extension and the cached signed CBOR may also diverge.
    let mut tampered = removal.clone();
    tampered
        .header
        .extensions
        .commitment
        .as_mut()
        .unwrap()
        .digest[2] ^= 1;
    let other = MootGroupStore::in_memory(MOOT);
    let create = store
        .get(&removal.header.backlink.unwrap())
        .await
        .unwrap()
        .unwrap();
    other.accept(&create).await.unwrap();
    assert!(other.accept(&tampered).await.is_err());
    tampered.header.extensions.commitment = None;
    assert!(other.accept(&tampered).await.is_err());
    assert!(other.accept(&removal).await.unwrap());
}

#[tokio::test]
async fn identity_can_sign_only_write_losing_demotions_with_evidence() {
    use MootAccessLevel::{Manage, Pull, Read, Write};
    let identity = InMemoryProvider::from_seed(ADMIN);
    for (before, after) in [(Manage, Read), (Write, Pull), (Write, Read)] {
        let store = MootGroupStore::in_memory(MOOT);
        store
            .author_for_identity(
                &identity,
                create_members(identity.master_public_key().to_bytes(), before),
            )
            .await
            .unwrap();
        let demote = MootMembershipAction::Demote {
            member: MEMBER,
            access: after,
        };
        let change = store
            .author_for_identity_with_commitment(&identity, demote, commitment())
            .await
            .unwrap();
        let peer = MootGroupStore::in_memory(MOOT);
        peer.accept_drop_records(&store.drop_records().await.unwrap())
            .await
            .unwrap();
        let snapshot = peer.snapshot().await.unwrap();
        assert_eq!(snapshot.rejected_operations, 0);
        assert!(snapshot.members.contains(&MootMember {
            member: MEMBER,
            access: after
        }));
        assert_eq!(
            peer.get(&change.hash)
                .await
                .unwrap()
                .unwrap()
                .header
                .extensions
                .commitment,
            Some(commitment())
        );
    }
}

#[tokio::test]
async fn evidence_is_refused_on_other_actions_and_without_a_purpose() {
    use MootAccessLevel::{Manage, Pull, Read, Write};
    let store = MootGroupStore::in_memory(MOOT);
    store
        .author_seed(ADMIN, create_members(admin_key(), Manage))
        .await
        .unwrap();
    for action in [
        MootMembershipAction::Demote {
            member: MEMBER,
            access: Write,
        },
        MootMembershipAction::Add {
            member: [5; 32],
            access: Read,
        },
        MootMembershipAction::Promote {
            member: MEMBER,
            access: Manage,
        },
    ] {
        assert!(matches!(
            store
                .author_seed_with_commitment(ADMIN, action, commitment())
                .await,
            Err(MootGroupStoreError::Wire(
                MootGroupWireError::InvalidCommitment
            ))
        ));
    }
    assert!(
        store
            .author_seed_with_commitment(
                ADMIN,
                MootMembershipAction::Remove { member: MEMBER },
                MembershipCommitment {
                    purpose: "  ".into(),
                    ..commitment()
                }
            )
            .await
            .is_err()
    );
    assert_eq!(store.snapshot().await.unwrap().retained_operations, 1);
    let store = MootGroupStore::in_memory(MOOT);
    store
        .author_seed(ADMIN, create_members(admin_key(), Read))
        .await
        .unwrap();
    let demote = MootMembershipAction::Demote {
        member: MEMBER,
        access: Pull,
    };
    assert!(
        store
            .author_seed_with_commitment(ADMIN, demote.clone(), commitment())
            .await
            .is_err()
    );
    store.author_seed(ADMIN, demote).await.unwrap();
}

#[tokio::test]
async fn peer_checks_the_old_role_at_signed_heads_after_dependencies_arrive() {
    use MootAccessLevel::{Manage, Pull, Read, Write};
    let manager = SigningKey::from_bytes(&[4; 32]);
    let manager_id = *manager.verifying_key().as_bytes();
    let init = MootMembershipRecord {
        action: MootMembershipAction::Create {
            initial_members: vec![
                MootMember {
                    member: admin_key(),
                    access: Manage,
                },
                MootMember {
                    member: manager_id,
                    access: Manage,
                },
                MootMember {
                    member: MEMBER,
                    access: Read,
                },
            ],
        },
        dependencies: vec![],
        author_attestation: None,
    };
    let create = to_operation_seed(ADMIN, MOOT, &init, 0, None);
    let change = |access| {
        let record = MootMembershipRecord {
            action: MootMembershipAction::Demote {
                member: MEMBER,
                access,
            },
            dependencies: vec![*create.hash.as_bytes()],
            author_attestation: None,
        };
        sign_record(
            manager_id,
            |bytes| Ok(manager.sign(bytes).to_bytes()),
            MootGroupExt {
                moot_id: MOOT,
                commitment: Some(commitment()),
            },
            &record,
            0,
            None,
        )
        .unwrap()
    };
    let peer = MootGroupStore::in_memory(MOOT);
    assert!(peer.accept(&change(Write)).await.is_err());
    let rejected = change(Pull);
    peer.accept(&rejected).await.unwrap();
    assert!(
        !peer
            .group()
            .await
            .unwrap()
            .accepts_change(rejected.hash.as_bytes())
    );
    assert!(
        !peer
            .group()
            .await
            .unwrap()
            .accepts_evidence(rejected.hash.as_bytes())
    );
    assert_eq!(peer.snapshot().await.unwrap().pending_operations, 1);
    peer.accept(&create).await.unwrap();
    peer.author_seed(
        ADMIN,
        MootMembershipAction::Promote {
            member: MEMBER,
            access: Write,
        },
    )
    .await
    .unwrap();
    let snapshot = peer.snapshot().await.unwrap();
    assert_eq!(snapshot.rejected_operations, 1);
    assert!(
        !peer
            .group()
            .await
            .unwrap()
            .accepts_change(rejected.hash.as_bytes())
    );
    assert!(
        !peer
            .group()
            .await
            .unwrap()
            .accepts_evidence(rejected.hash.as_bytes())
    );
    assert_eq!(snapshot.pending_operations, 0);
    assert!(snapshot.members.contains(&MootMember {
        member: MEMBER,
        access: Write
    }));
}

#[tokio::test]
async fn concurrent_manager_removal_suppresses_a_previously_accepted_commitment() {
    use MootAccessLevel::{Manage, Write};
    let manager_seed = [8; 32];
    let manager = *SigningKey::from_bytes(&manager_seed)
        .verifying_key()
        .as_bytes();
    let first = MootGroupStore::in_memory(MOOT);
    let second = MootGroupStore::in_memory(MOOT);
    let init = first
        .author_seed(
            ADMIN,
            MootMembershipAction::Create {
                initial_members: vec![
                    MootMember {
                        member: admin_key(),
                        access: Manage,
                    },
                    MootMember {
                        member: manager,
                        access: Manage,
                    },
                    MootMember {
                        member: MEMBER,
                        access: Write,
                    },
                ],
            },
        )
        .await
        .unwrap();
    second.accept(&init).await.unwrap();
    let cut = first
        .author_seed_with_commitment(
            manager_seed,
            MootMembershipAction::Remove { member: MEMBER },
            commitment(),
        )
        .await
        .unwrap();
    let revoke = second
        .author_seed(ADMIN, MootMembershipAction::Remove { member: manager })
        .await
        .unwrap();
    assert!(
        first
            .group()
            .await
            .unwrap()
            .accepts_evidence(cut.hash.as_bytes())
    );
    first.accept(&revoke).await.unwrap();
    second.accept(&cut).await.unwrap();
    for peer in [first, second] {
        let group = peer.group().await.unwrap();
        assert!(!group.accepts_change(cut.hash.as_bytes()));
        assert!(!group.accepts_evidence(cut.hash.as_bytes()));
        assert!(group.member_snapshots().contains(&MootMember {
            member: MEMBER,
            access: Write
        }));
    }
}
