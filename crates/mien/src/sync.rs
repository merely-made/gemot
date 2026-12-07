// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Two-peer convergence for the standing lane.
//!
//! After the sibling-posture purity split, gemot no longer owns p2panda-net:
//! the pump (the [`murm_sync::JoinedSpace`] sessions and drain) is
//! **host-composed**, and standing keeps only the store, wire-level admission,
//! and ledger fold. The standing lane is receive-only (authoring is a direct
//! `store.insert`, no live publish), so the host just builds the session, drives
//! it, and folds. These tests play the host so the lane's convergence stays
//! covered without a production `SyncedMoot` type.

#![cfg(test)]

use std::sync::Arc;

use identity::{Ed25519Keypair, IdentityProvider, InMemoryProvider};
use muniment::MemoryBackend;
use murm_sync::JoinedSpace;
use murm_sync::{IrohOverlay, PeerSource, SpaceHost};
use p2panda_core::Operation;
use transport::{IrohTransport, PeerID};

use crate::event::{ChainRoot, CommitmentId, Scope, StandingEvent};
use crate::ledger::{Ledger, StandingConfig};
use crate::store::{StandingStore, StandingStoreError};
use crate::wire::{StandingExt, to_operation};

const MOOT: [u8; 32] = [0x33; 32];

/// A host-composed standing session: the store to fold and the joined space sync
/// session. The standing lane is receive-only, so nothing publishes on the
/// live lane.
struct StandingSession {
    store: StandingStore<MemoryBackend>,
    moot_id: [u8; 32],
    joined: JoinedSpace<StandingExt>,
}

impl StandingSession {
    async fn join(
        host: &SpaceHost,
        peers: &impl PeerSource,
        store: StandingStore<MemoryBackend>,
        moot_id: [u8; 32],
    ) -> Self {
        let accept_store = store.clone();
        let joined = JoinedSpace::join::<_, u64, _, _>(
            host,
            peers,
            stickleback::lane_id("gemot/standing/v1", moot_id),
            store.sync_store(),
            moot_id,
            move |op: Operation<StandingExt>| {
                let store = accept_store.clone();
                async move { matches!(store.accept(moot_id, &op).await, Ok(true)) }
            },
        )
        .await
        .expect("standing join");
        Self {
            store,
            moot_id,
            joined,
        }
    }

    async fn ledger(&self, config: StandingConfig) -> Result<Ledger, StandingStoreError> {
        self.store.fold_moot(self.moot_id, config).await
    }
}

/// A `commit -> fulfil -> govern` chained log for `kp` (scores 11).
fn commit_fulfil_govern(kp: &Ed25519Keypair) -> Vec<Operation<StandingExt>> {
    let by = ChainRoot(kp.public_key().to_bytes());
    let cid = CommitmentId([0xc1; 32]);
    let e0 = StandingEvent::CommitmentMade {
        by,
        commitment: cid,
        scope: Scope("host/cluster".into()),
        cadence_ms: 1_000,
        duration_ms: None,
        at_ms: 1_000,
    };
    let e1 = StandingEvent::CommitmentFulfilled {
        by,
        commitment: cid,
        at_ms: 1_050,
    };
    let e2 = StandingEvent::GovernanceParticipation { by, at_ms: 1_100 };
    let op0 = to_operation(kp, MOOT, &e0, 0, None);
    let op1 = to_operation(kp, MOOT, &e1, 1, Some(*op0.hash.as_bytes()));
    let op2 = to_operation(kp, MOOT, &e2, 2, Some(*op1.hash.as_bytes()));
    vec![op0, op1, op2]
}

/// Two real p2panda-net peers: A holds a standing log before B connects, B
/// catches up over space sync, and both fold their stores to the same score.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_moots_converge_on_the_same_scores() {
    let alice_provider = Arc::new(InMemoryProvider::from_seed([40; 32]));
    let bob_provider = Arc::new(InMemoryProvider::from_seed([41; 32]));
    let alice_id = PeerID::from_public_key(alice_provider.master_public_key());
    let bob_id = PeerID::from_public_key(bob_provider.master_public_key());
    let alice_kp = alice_provider.master_keypair().clone();
    let bob_kp = bob_provider.master_keypair().clone();

    let alice_t = IrohOverlay::builder()
        .gossip()
        .mount(Arc::new(
            IrohTransport::builder(&alice_kp)
                .bind()
                .await
                .expect("bind alice"),
        ))
        .await
        .expect("bind alice");
    let bob_t = IrohOverlay::builder()
        .gossip()
        .mount(Arc::new(
            IrohTransport::builder(&bob_kp)
                .bind()
                .await
                .expect("bind bob"),
        ))
        .await
        .expect("bind bob");

    // The standing author is a derived persona key; the transport runs on the
    // master key. Peer A authors, peer B only receives.
    let author = alice_provider.derive_keypair(b"standing-author").unwrap();
    let author_root = ChainRoot(author.public_key().to_bytes());

    // GossipPeers finds neighbours on the derived overlay topic: tag peers with it.
    let overlay = murm_sync::sync_overlay_topic(MOOT);
    alice_t
        .add_peer(bob_t.endpoint_addr().await.unwrap())
        .await
        .unwrap();
    alice_t.set_topics(bob_id, &[overlay]).await.unwrap();
    bob_t
        .add_peer(alice_t.endpoint_addr().await.unwrap())
        .await
        .unwrap();
    bob_t.set_topics(alice_id, &[overlay]).await.unwrap();

    // Alice holds a 3-event standing log before bob connects (offline catch-up).
    let alice_store = StandingStore::in_memory();
    for op in commit_fulfil_govern(&author) {
        alice_store.insert(&op).await.unwrap();
    }
    let bob_store = StandingStore::in_memory();

    let (a_ep, a_gossip) = alice_t.space_parts().expect("alice sync parts");
    let (b_ep, b_gossip) = bob_t.space_parts().expect("bob sync parts");
    let alice_moot = StandingSession::join(&a_ep, &a_gossip, alice_store, MOOT).await;
    let bob_moot = StandingSession::join(&b_ep, &b_gossip, bob_store, MOOT).await;

    // Bob catches up over space sync and folds the synced log to score 11.
    let converged = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let ledger = bob_moot.ledger(StandingConfig::default()).await.unwrap();
            if ledger.score(&author_root, 5_000) == 11 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    })
    .await;
    assert!(
        converged.is_ok(),
        "bob converged on alice's standing score over space sync within the timeout"
    );

    // Both peers compute the identical score from their own stores.
    let alice_score = alice_moot
        .ledger(StandingConfig::default())
        .await
        .unwrap()
        .score(&author_root, 5_000);
    let bob_score = bob_moot
        .ledger(StandingConfig::default())
        .await
        .unwrap()
        .score(&author_root, 5_000);
    assert_eq!(bob_score, alice_score, "both peers project the same score");
    assert_eq!(bob_score, 11, "+10 fulfil, +1 govern");

    // Real (non-placebo) sync feedback recorded the catch-up.
    let status = bob_moot.joined.sync_status();
    assert!(
        status.ops_received >= 3,
        "sync status recorded the caught-up ops (got {})",
        status.ops_received
    );
    assert!(status.last_activity_ms.is_some());

    // The manual checkpoint returns quickly (already synced).
    let round = bob_moot.joined.resync().await;
    println!(
        "standing resync checkpoint: items_received={}",
        round.items_received
    );
}

/// The same convergence, bootstrapped by **ticket** — the host's "connect to
/// peer" path. Each side parses the other's ticket string (not its raw
/// `EndpointAddr`), proving `transport::ticket` / `add_peer_ticket` drive a real
/// Space sync convergence end to end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_moots_converge_bootstrapped_by_ticket() {
    let alice_provider = Arc::new(InMemoryProvider::from_seed([50; 32]));
    let bob_provider = Arc::new(InMemoryProvider::from_seed([51; 32]));
    let alice_kp = alice_provider.master_keypair().clone();
    let bob_kp = bob_provider.master_keypair().clone();

    let alice_t = IrohOverlay::builder()
        .gossip()
        .mount(Arc::new(
            IrohTransport::builder(&alice_kp)
                .bind()
                .await
                .expect("bind alice"),
        ))
        .await
        .expect("bind alice");
    let bob_t = IrohOverlay::builder()
        .gossip()
        .mount(Arc::new(
            IrohTransport::builder(&bob_kp)
                .bind()
                .await
                .expect("bind bob"),
        ))
        .await
        .expect("bind bob");

    let author = alice_provider.derive_keypair(b"standing-author").unwrap();
    let author_root = ChainRoot(author.public_key().to_bytes());

    // Bootstrap by ticket: each side parses the other's ticket (learning its
    // PeerID + transport info) and tags it on the derived overlay topic.
    let overlay = murm_sync::sync_overlay_topic(MOOT);
    let bob_learns_alice = bob_t
        .add_peer_ticket(&alice_t.ticket().await.unwrap())
        .await
        .unwrap();
    bob_t
        .set_topics(bob_learns_alice, &[overlay])
        .await
        .unwrap();
    let alice_learns_bob = alice_t
        .add_peer_ticket(&bob_t.ticket().await.unwrap())
        .await
        .unwrap();
    alice_t
        .set_topics(alice_learns_bob, &[overlay])
        .await
        .unwrap();

    let alice_store = StandingStore::in_memory();
    for op in commit_fulfil_govern(&author) {
        alice_store.insert(&op).await.unwrap();
    }
    let bob_store = StandingStore::in_memory();

    let (a_ep, a_gossip) = alice_t.space_parts().expect("alice sync parts");
    let (b_ep, b_gossip) = bob_t.space_parts().expect("bob sync parts");
    let alice_moot = StandingSession::join(&a_ep, &a_gossip, alice_store, MOOT).await;
    let bob_moot = StandingSession::join(&b_ep, &b_gossip, bob_store, MOOT).await;

    let converged = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let score = bob_moot
                .ledger(StandingConfig::default())
                .await
                .unwrap()
                .score(&author_root, 5_000);
            if score == 11 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    })
    .await;
    assert!(
        converged.is_ok(),
        "bob converged on alice's score via a ticket-bootstrapped connection"
    );
    let alice_score = alice_moot
        .ledger(StandingConfig::default())
        .await
        .unwrap()
        .score(&author_root, 5_000);
    let bob_score = bob_moot
        .ledger(StandingConfig::default())
        .await
        .unwrap()
        .score(&author_root, 5_000);
    assert_eq!(
        bob_score, alice_score,
        "both peers agree after a ticket bootstrap"
    );
    assert_eq!(bob_score, 11);
}
