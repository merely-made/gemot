use super::*;
use identity::Ed25519Keypair;
use insigne::document::{Role, device::DeviceDocument, persona::PersonaDocument};
use std::convert::Infallible;

const PLACE: [u8; 32] = [9; 32];
const A: &str = "aaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbb";
const BEFORE: &str = "2026-12-24T00:00:00Z";
const AFTER: &str = "2026-12-25T00:00:00Z";

fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_seed([seed; 32])
}

fn public(seed: u8) -> [u8; 32] {
    key(seed).public_key().to_bytes()
}

fn docs(tag: &str, both: bool, place: [u8; 32]) -> (Writer, String, String) {
    let when = if both { BEFORE } else { AFTER };
    let mut list = PersonaDocument::new(public(1)).with_device(A, public(2)).unwrap();
    if both {
        list = list.with_device(B, public(3)).unwrap();
    }
    let doc = if tag == A { 2 } else { 3 };
    let author = doc + 10;
    let device = DeviceDocument::new(&list, tag).unwrap()
        .with_key(Role::Author, &writer_label(place), public(author)).unwrap()
        .with_key(Role::Carrier, &writer_label(place), public(author + 10)).unwrap()
        .sign(when, |hash| Ok::<_, Infallible>(key(doc).sign(hash).to_bytes())).unwrap();
    let list = list.sign(when, |hash| Ok::<_, Infallible>(key(1).sign(hash).to_bytes())).unwrap();
    let writer = Writer::elsewhere(public(author), public(1), move |msg| Ok(key(author).sign(msg).to_bytes()));
    let text = |object| serde_json::Value::Object(object).to_string();
    (writer, text(list), text(device))
}

#[tokio::test]
async fn one_place_holds_both_machines_and_removal_survives_late_presentation() {
    let home = PlaceDirectory::in_memory(PLACE);
    let peer = PlaceDirectory::in_memory(PLACE);
    let (a, list, device) = docs(A, true, PLACE);
    let one = home.present(&a, list.clone(), device.clone()).await.unwrap().unwrap();
    assert!(home.present(&a, list, device).await.unwrap().is_none());
    let (b, list, device) = docs(B, true, PLACE);
    let two = home.present(&b, list, device).await.unwrap().unwrap();
    let writers = home.snapshot().await.unwrap();
    for machine in [&a, &b] {
        assert_eq!(writers.author(public(1), machine.public_key()), Ok(public(1)));
    }
    assert_eq!(writers.author(public(7), b.public_key()), Err(Unlisted::WrongWriter));
    let (a, list, device) = docs(A, false, PLACE);
    let drop_b = home.present(&a, list, device).await.unwrap().unwrap();
    assert_eq!(home.snapshot().await.unwrap().author(public(1), b.public_key()), Err(Unlisted::Removed));
    peer.accept(&one).await.unwrap();
    peer.accept(&drop_b).await.unwrap();
    assert_eq!(peer.snapshot().await.unwrap().author(public(1), b.public_key()), Err(Unlisted::Pending));
    peer.accept(&two).await.unwrap();
    let writers = peer.snapshot().await.unwrap();
    assert_eq!(writers.author(public(1), b.public_key()), Err(Unlisted::Removed));
    assert_eq!(writers.author(public(1), a.public_key()), Ok(public(1)));
}

#[tokio::test]
async fn a_different_place_machine_or_person_cannot_present_these_documents() {
    let held = PlaceDirectory::in_memory(PLACE);
    let (a, list, device) = docs(A, true, [8; 32]);
    assert!(held.present(&a, list, device).await.is_err());
    let (b, _, _) = docs(B, true, PLACE);
    let (a, list, device) = docs(A, true, PLACE);
    assert!(held.present(&b, list.clone(), device.clone()).await.is_err());
    let wrong = Writer::elsewhere(public(12), public(7), |msg| Ok(key(12).sign(msg).to_bytes()));
    assert!(held.present(&wrong, list.clone(), device.clone()).await.is_err());
    let operation = held.present(&a, list, device).await.unwrap().unwrap();
    assert!(PlaceDirectory::in_memory([7; 32]).accept(&operation).await.is_err());
}

#[tokio::test]
async fn membership_waits_for_the_writer_and_keeps_only_prior_changes_on_removal() {
    use crate::moot::{MootAccessLevel, MootMember, MootMembershipAction};
    use crate::moot::group::store::MootGroupStore;
    let source = PlaceDirectory::in_memory(PLACE);
    let target = PlaceDirectory::in_memory(PLACE);
    let out = MootGroupStore::in_memory(PLACE).with_directory(source.clone());
    let incoming = MootGroupStore::in_memory(PLACE).with_directory(target.clone());
    let (b, list, device) = docs(B, true, PLACE);
    let present = source.present(&b, list, device).await.unwrap().unwrap();
    let create = MootMembershipAction::Create {
        initial_members: vec![MootMember { member: public(1), access: MootAccessLevel::Manage }],
    };
    let made = out.author_listed(&b, create, None).await.unwrap();
    assert!(!incoming.accept(&made).await.unwrap());
    assert!(incoming.operations().await.unwrap().is_empty());
    assert!(incoming.snapshot().await.unwrap().members.is_empty());
    target.accept(&present).await.unwrap();
    let snapshot = incoming.snapshot().await.unwrap();
    assert_eq!(snapshot.members[0].member, public(1));
    assert_eq!(snapshot.retained_operations, 1);

    let (a, list, device) = docs(A, false, PLACE);
    target.present(&a, list, device).await.unwrap();
    let add = MootMembershipAction::Add { member: public(8), access: MootAccessLevel::Read };
    let late = out.author_listed(&b, add.clone(), None).await.unwrap();
    assert!(incoming.accept(&late).await.is_err());
    assert!(incoming.author_listed(&b, add.clone(), None).await.is_err());
    assert_eq!(incoming.snapshot().await.unwrap().members.len(), 1);
    incoming.author_listed(&a, add, None).await.unwrap();
    assert_eq!(incoming.snapshot().await.unwrap().members.len(), 2);
}

#[tokio::test]
async fn cannot_publish_another_services_keys_under_a_valid_place_signature() {
    let place = PlaceDirectory::in_memory(PLACE);
    let (a, text, _) = docs(A, true, PLACE);
    let list = PersonaDocument::parse_signed(&text).unwrap();
    let device = DeviceDocument::new(list.document(), A).unwrap()
        .with_key(Role::Author, &writer_label(PLACE), public(12)).unwrap()
        .with_key(Role::Carrier, &writer_label(PLACE), public(22)).unwrap()
        .with_key(Role::Carrier, "unrelated", public(23)).unwrap()
        .sign(BEFORE, |hash| Ok::<_, Infallible>(key(2).sign(hash).to_bytes())).unwrap();
    let device = serde_json::Value::Object(device).to_string();
    let refusal = place.present(&a, text, device).await.unwrap_err();
    assert!(refusal.to_string().contains("separate document"));
    assert!(place.snapshot().await.unwrap().known.is_empty());
}
