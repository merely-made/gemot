use std::borrow::Borrow;
use std::collections::BTreeSet;

use p2auth::Access;
use p2core::VerifyingKey;
use p2core::traits::Digest;
use p2enc::Rng;
use p2spaces::space::SpaceOutput;
use p2spaces::{Event, SpaceEvent, SpaceId, SpacesArgs};
use spaces_eval::{MapPeer, exchange_bundles};
use spaces_eval::{TestConditions, TestOperation};

type Op = TestOperation;

fn space_id() -> SpaceId {
    SpaceId::digest(b"r25-space")
}

fn ops(output: SpaceOutput<TestConditions, Op>) -> Vec<Op> {
    output
        .messages
        .into_iter()
        .map(|(message, _)| message)
        .collect()
}

async fn deliver(peer: &MapPeer, messages: &[Op]) -> Vec<Event<TestConditions>> {
    let mut events = Vec::new();
    for message in messages {
        events.extend(peer.receive(message).await.unwrap());
    }
    events
}

fn applications(events: &[Event<TestConditions>]) -> Vec<Vec<u8>> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Application { data, .. } => Some(data.clone()),
            _ => None,
        })
        .collect()
}

fn ejected(events: &[Event<TestConditions>]) -> bool {
    events
        .iter()
        .any(|event| matches!(event, Event::Spaces(SpaceEvent::Ejected { .. })))
}

fn ids(members: &[(VerifyingKey, Access<TestConditions>)]) -> BTreeSet<VerifyingKey> {
    members.iter().map(|(id, _)| *id).collect()
}

fn direct_recipients(message: &Op) -> BTreeSet<VerifyingKey> {
    let args: &SpacesArgs<TestConditions> = message.borrow();
    match args {
        SpacesArgs::KeyAgreement {
            direct_messages, ..
        } => direct_messages
            .iter()
            .map(|direct| direct.recipient)
            .collect(),
        _ => BTreeSet::new(),
    }
}

struct Founded {
    alice: MapPeer,
    bob: MapPeer,
    claire: MapPeer,
    dave: MapPeer,
    log: Vec<Op>,
}

async fn founded() -> Founded {
    let alice = MapPeer::new(1);
    let bob = MapPeer::new(2);
    let claire = MapPeer::new(3);
    let dave = MapPeer::new(4);
    exchange_bundles(&[&alice, &bob, &claire, &dave]).await;
    let (space, output) = alice
        .manager
        .create_space(
            space_id(),
            &[
                (bob.manager.id(), Access::manage()),
                (claire.manager.id(), Access::read()),
            ],
        )
        .await
        .unwrap();
    drop(space);
    let log = ops(output);
    deliver(&bob, &log).await;
    deliver(&claire, &log).await;
    Founded {
        alice,
        bob,
        claire,
        dave,
        log,
    }
}

#[tokio::test]
async fn c1_concurrent_remove_beats_the_removed_managers_add() {
    let mut f = founded().await;
    let alice_space = f.alice.manager.space(space_id()).joined().await.unwrap();
    let bob_space = f.bob.manager.space(space_id()).joined().await.unwrap();

    let removal = ops(alice_space.remove(f.bob.manager.id()).await.unwrap());
    let addition = ops(bob_space
        .add(f.dave.manager.id(), Access::read())
        .await
        .unwrap());

    deliver(&f.alice, &addition).await;
    let bob_events = deliver(&f.bob, &removal).await;
    f.log.extend(removal);
    f.log.extend(addition);

    let alice_members = ids(&alice_space.members().await.unwrap());
    assert_eq!(
        alice_members,
        BTreeSet::from([f.alice.manager.id(), f.claire.manager.id()]),
        "bob's concurrent add of dave did not take effect"
    );
    assert!(ejected(&bob_events), "bob learns he was ejected");
    assert_eq!(
        ids(&bob_space.members().await.unwrap()),
        alice_members,
        "alice and bob converge"
    );

    let welcome = ops(alice_space
        .add(f.dave.manager.id(), Access::read())
        .await
        .unwrap());
    f.log.extend(welcome);
    let (after, _) = alice_space.publish(b"after the conflict").await.unwrap();
    f.log.push(after);
    let dave_events = deliver(&f.dave, &f.log).await;
    assert_eq!(
        applications(&dave_events),
        vec![b"after the conflict".to_vec()]
    );
}

#[tokio::test]
async fn c2_nested_device_group_is_a_space_member() {
    let phone = MapPeer::new(1);
    let laptop = MapPeer::new(2);
    let watch = MapPeer::new(3);
    exchange_bundles(&[&phone, &laptop, &watch]).await;

    let (devices, created) = phone
        .manager
        .create_group(&[
            (phone.manager.id(), Access::manage()),
            (laptop.manager.id(), Access::manage()),
        ])
        .await
        .unwrap();
    let device_group = devices.id();
    let mut log = vec![created.message];

    let (space, output) = phone
        .manager
        .create_space(space_id(), &[(device_group, Access::write())])
        .await
        .unwrap();
    log.extend(ops(output));

    let actors = ids(&space.actors().await.unwrap());
    assert!(
        actors.contains(&device_group),
        "the group itself is an actor"
    );
    let members = ids(&space.members().await.unwrap());
    assert!(members.contains(&phone.manager.id()) && members.contains(&laptop.manager.id()));
    assert!(
        !members.contains(&device_group),
        "members are flattened to individuals"
    );

    deliver(&laptop, &log).await;
    let delivered = log.len();
    let laptop_space = laptop.manager.space(space_id()).joined().await.unwrap();
    assert_eq!(ids(&laptop_space.members().await.unwrap()), members);

    let addition = devices
        .add(watch.manager.id(), Access::write())
        .await
        .unwrap();
    log.push(addition.message);
    let repair = space.repair(&[device_group]).await.unwrap();
    log.extend(repair.messages.into_iter().map(|(message, _)| message));
    let members = ids(&space.members().await.unwrap());
    assert!(members.contains(&watch.manager.id()), "{members:?}");

    let removal = devices.remove(laptop.manager.id()).await.unwrap();
    log.push(removal.message);
    let repair = space.repair(&[device_group]).await.unwrap();
    log.extend(repair.messages.into_iter().map(|(message, _)| message));
    let members = ids(&space.members().await.unwrap());
    assert!(members.contains(&phone.manager.id()) && members.contains(&watch.manager.id()));
    assert!(!members.contains(&laptop.manager.id()), "{members:?}");

    let (after, _) = space.publish(b"after the device left").await.unwrap();
    deliver(&laptop, &log[delivered..]).await;
    let refused = laptop.receive(&after).await.unwrap_err();
    assert!(
        format!("{refused:?}").contains("UnknownGroupSecret"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn c3_removal_rotates_the_secret_towards_remaining_members_only() {
    let mut f = founded().await;
    let space = f.alice.manager.space(space_id()).joined().await.unwrap();

    let (before, _) = space.publish(b"before removal").await.unwrap();
    let removal = ops(space.remove(f.bob.manager.id()).await.unwrap());
    let membership = removal.last().unwrap();
    assert_eq!(
        direct_recipients(membership),
        BTreeSet::from([f.claire.manager.id()]),
        "the new secret is addressed to claire, not to bob"
    );
    let (after, _) = space.publish(b"after removal").await.unwrap();

    let bob_before = deliver(&f.bob, std::slice::from_ref(&before)).await;
    let claire_before = deliver(&f.claire, std::slice::from_ref(&before)).await;
    assert_eq!(applications(&bob_before), vec![b"before removal".to_vec()]);
    assert_eq!(
        applications(&claire_before),
        vec![b"before removal".to_vec()]
    );

    deliver(&f.claire, &removal).await;
    let claire_after = deliver(&f.claire, std::slice::from_ref(&after)).await;
    assert_eq!(applications(&claire_after), vec![b"after removal".to_vec()]);

    deliver(&f.bob, &removal).await;
    let refused = f.bob.receive(&after).await.unwrap_err();
    assert!(
        format!("{refused:?}").contains("UnknownGroupSecret"),
        "{refused:?}"
    );
    f.log.push(before);
}

#[tokio::test]
async fn c4_an_offline_revoked_peer_is_ejected_and_filtered() {
    let f = founded().await;
    let alice_space = f.alice.manager.space(space_id()).joined().await.unwrap();
    let bob_space = f.bob.manager.space(space_id()).joined().await.unwrap();

    let removal = ops(alice_space.remove(f.bob.manager.id()).await.unwrap());
    let (after, _) = alice_space.publish(b"secret after removal").await.unwrap();
    let (from_bob, _) = bob_space.publish(b"from a revoked peer").await.unwrap();

    let alice_events = f.alice.receive(&from_bob).await.unwrap();
    assert!(
        applications(&alice_events).is_empty(),
        "a concurrent write by the removed member is filtered"
    );

    let bob_events = deliver(&f.bob, &removal).await;
    assert!(ejected(&bob_events));
    let refused = f.bob.receive(&after).await.unwrap_err();
    assert!(
        format!("{refused:?}").contains("UnknownGroupSecret"),
        "{refused:?}"
    );
    assert!(
        f.alice
            .manager
            .removed_space_members(space_id())
            .await
            .unwrap()
            .contains(&f.bob.manager.id())
    );
}

#[tokio::test]
async fn c5_cold_reopen_resumes_the_space() {
    let f = founded().await;
    let Founded { alice, claire, .. } = f;
    let members_before = {
        let space = alice.manager.space(space_id()).joined().await.unwrap();
        ids(&space.members().await.unwrap())
    };
    let MapPeer {
        store, credentials, ..
    } = alice;

    let reopened = MapPeer::reopen(store, credentials, Rng::from_seed([9; 32]));
    assert!(reopened.manager.has_joined_space(space_id()).await.unwrap());
    let space = reopened.manager.space(space_id()).joined().await.unwrap();
    assert_eq!(ids(&space.members().await.unwrap()), members_before);

    let (message, _) = space.publish(b"after reopen").await.unwrap();
    let events = deliver(&claire, std::slice::from_ref(&message)).await;
    assert_eq!(applications(&events), vec![b"after reopen".to_vec()]);
}

#[tokio::test]
async fn c6_manager_runs_over_a_store_that_is_not_sqlite() {
    let alice = MapPeer::new(1);
    let bob = MapPeer::new(2);
    exchange_bundles(&[&alice, &bob]).await;
    let (_space, output) = alice
        .manager
        .create_space(space_id(), &[(bob.manager.id(), Access::read())])
        .await
        .unwrap();
    let log = ops(output);
    deliver(&bob, &log).await;
    let space = alice.manager.space(space_id()).joined().await.unwrap();
    let (message, _) = space.publish(b"no sqlite").await.unwrap();
    let events = deliver(&bob, std::slice::from_ref(&message)).await;
    assert_eq!(applications(&events), vec![b"no sqlite".to_vec()]);
}

#[tokio::test]
async fn c7_a_late_member_reads_earlier_data() {
    let mut f = founded().await;
    let space = f.alice.manager.space(space_id()).joined().await.unwrap();
    let (early, _) = space.publish(b"written before dave joined").await.unwrap();
    let early_id = early.hash();
    f.log.push(early);
    let welcome = ops(space
        .add(f.dave.manager.id(), Access::read())
        .await
        .unwrap());
    f.log.extend(welcome);

    let events = deliver(&f.dave, &f.log).await;
    let delivered_ids: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            Event::Application { operation_id, .. } => Some(*operation_id),
            _ => None,
        })
        .collect();
    assert_eq!(delivered_ids, vec![early_id]);
    assert_eq!(
        applications(&events),
        vec![b"written before dave joined".to_vec()]
    );
}
