// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

use super::*;
use crate::moot::{MootAccessLevel, MootMember};
use identity::InMemoryProvider;

#[tokio::test]
async fn a_request_is_not_authority_and_cannot_be_rebased_or_replayed() {
    let moot_id = [3; 32];
    let owner = InMemoryProvider::from_seed([1; 32]);
    let manager = owner.master_public_key().to_bytes();
    let member = [2; 32];
    let store = MootGroupStore::in_memory(moot_id);
    store
        .author_for_identity(
            &owner,
            MootMembershipAction::Create {
                initial_members: vec![
                    MootMember {
                        member: manager,
                        access: MootAccessLevel::Manage,
                    },
                    MootMember {
                        member,
                        access: MootAccessLevel::Write,
                    },
                ],
            },
        )
        .await
        .unwrap();
    let request = MembershipCommitmentRequest {
        moot_id,
        manager,
        auth_heads: store.snapshot().await.unwrap().auth_heads,
        action: MootMembershipAction::Remove { member },
        commitment: MembershipCommitment {
            purpose: "test.frontier.v1".into(),
            digest: [7; 32],
        },
    };
    let packet = serde_json::to_vec(&request).unwrap();
    let mut parsed: MembershipCommitmentRequest = serde_json::from_slice(&packet).unwrap();
    assert_eq!(parsed, request);
    let other = InMemoryProvider::from_seed([9; 32]);
    assert!(store.approve_commitment(&other, &parsed).await.is_err());
    parsed.moot_id = [9; 32];
    assert!(store.approve_commitment(&owner, &parsed).await.is_err());
    assert_eq!(store.snapshot().await.unwrap().retained_operations, 1);
    store
        .author_for_identity(
            &owner,
            MootMembershipAction::Add {
                member: [6; 32],
                access: MootAccessLevel::Read,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        store.approve_commitment(&owner, &request).await,
        Err(MootGroupStoreError::InvalidRequest)
    ));
    let current = MembershipCommitmentRequest {
        auth_heads: store.snapshot().await.unwrap().auth_heads,
        ..request
    };
    let signed = store.approve_commitment(&owner, &current).await.unwrap();
    assert_eq!(
        from_operation(&signed).unwrap().dependencies,
        current.auth_heads
    );
    assert_eq!(
        signed.header.extensions.commitment.as_ref(),
        Some(&current.commitment)
    );
    assert!(store.approve_commitment(&owner, &current).await.is_err());
    let peer = MootGroupStore::in_memory(moot_id);
    peer.accept_drop_records(&store.drop_records().await.unwrap())
        .await
        .unwrap();
    assert!(
        peer.group()
            .await
            .unwrap()
            .accepts_evidence(signed.hash.as_bytes())
    );
}
