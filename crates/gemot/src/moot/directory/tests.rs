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
async fn private_delivery_is_only_for_the_second_listed_seat_and_stops_at_removal() {
    let directory = PlaceDirectory::in_memory(PLACE);
    let (a, list, device) = docs(A, true, PLACE);
    let (_, offer_a) = prepare_seat(PLACE, &a, list, device).await.unwrap();
    let (sender, _) = directory.take_offer(&offer_a).await.unwrap();
    let (b, list, device) = docs(B, true, PLACE);
    let (_, inbox, offer_b) = prepare_with_delivery(PLACE, &b, list.clone(), device.clone()).await.unwrap();
    let (_, other, wrong_offer) = prepare_with_delivery(PLACE, &b, list, device).await.unwrap();
    directory.take_offer(&offer_b).await.unwrap();
    let current = directory.snapshot().await.unwrap();
    let clear = b"the original private document permission";
    let bytes = private_delivery(&current, &a, &offer_b, clear).unwrap();
    assert!(!bytes.windows(clear.len()).any(|window| window == clear));
    assert!(private_delivery(&current, &b, &offer_b, clear).is_err());
    assert!(private_delivery(&current, &b, &offer_a, clear).is_err());
    assert!(open_delivery(&current, &sender, &wrong_offer, other, &bytes).is_err());
    let receive = |writers, message: &[u8]| {
        let local = stickleback::GroupSession::from_bytes(&inbox.to_bytes().unwrap()).unwrap();
        open_delivery(writers, &sender, &offer_b, local, message)
    };
    assert_eq!(receive(&current, &bytes).unwrap(), clear);
    let mut damaged = bytes.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(receive(&current, &damaged).is_err());
    let (_, list, device) = docs(A, false, PLACE);
    directory.present(&a, list, device).await.unwrap();
    let removed = directory.snapshot().await.unwrap();
    assert!(private_delivery(&removed, &a, &offer_b, clear).is_err());
    assert!(receive(&removed, &bytes).is_err());
}

#[tokio::test]
async fn an_offer_binds_its_own_seat_and_cannot_override_a_newer_removal() {
    let home = PlaceDirectory::in_memory(PLACE);
    let (a, list, device) = docs(A, true, PLACE);
    let (mut session, _) = prepare_seat(PLACE, &a, list.clone(), device.clone()).await.unwrap();
    home.present(&a, list, device).await.unwrap();
    let (b, list, device) = docs(B, true, PLACE);
    let (_, bytes) = prepare_seat(PLACE, &b, list, device).await.unwrap();
    let bare = offered_prekey(&bytes).unwrap();
    assert!(home.take_offer(&bare.to_bytes().unwrap()).await.is_err());
    assert!(PlaceDirectory::in_memory([7; 32]).take_offer(&bytes).await.is_err());
    let (bundle, person) = home.take_offer(&bytes).await.unwrap();
    assert_eq!(person, public(1));
    assert!(home.take_offer(&bytes).await.is_ok());
    home.snapshot().await.unwrap().register_seat(&mut session, &bundle).unwrap();
    assert_eq!(session.recipients_for_root(person).len(), 2);
    let (_, list, device) = docs(A, false, PLACE);
    home.present(&a, list, device).await.unwrap();
    assert!(home.take_offer(&bytes).await.is_err());
    assert!(home.snapshot().await.unwrap().register_seat(&mut session, &bundle).is_err());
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
    let service = home.clone();
    let current = service.live_snapshot().await.unwrap();
    assert!(Arc::ptr_eq(&current, &home.live_snapshot().await.unwrap()));
    let endpoint = current.endpoint(PLACE, public(23)).unwrap();
    assert_eq!(endpoint.master(), &public(1));
    assert_eq!(endpoint.key(Role::Author), Some(&b.public_key()));
    assert_ne!(endpoint.key(Role::Author), Some(&a.public_key()));
    assert!(writers.endpoint([8; 32], public(23)).is_err());
    assert!(writers.endpoint(PLACE, b.public_key()).is_err());
    let (a, list, device) = docs(A, false, PLACE);
    let drop_b = home.present(&a, list, device).await.unwrap().unwrap();
    let next = service.live_snapshot().await.unwrap();
    assert!(!Arc::ptr_eq(&current, &next));
    assert!(next.endpoint(PLACE, public(23)).is_err());
    assert_eq!(home.snapshot().await.unwrap().author(public(1), b.public_key()), Err(Unlisted::Removed));
    peer.accept(&one).await.unwrap();
    peer.accept(&drop_b).await.unwrap();
    assert_eq!(peer.snapshot().await.unwrap().author(public(1), b.public_key()), Err(Unlisted::Pending));
    peer.accept(&two).await.unwrap();
    let writers = peer.snapshot().await.unwrap();
    assert_eq!(writers.author(public(1), b.public_key()), Err(Unlisted::Removed));
    assert_eq!(writers.author(public(1), a.public_key()), Ok(public(1)));
    assert!(writers.endpoint(PLACE, public(23)).is_err());
    let remaining = writers.endpoint(PLACE, public(22)).unwrap();
    assert_eq!(remaining.key(Role::Author), Some(&a.public_key()));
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
async fn a_delegation_waits_for_its_issuer_and_loses_authority_on_removal() {
    use crate::moot::constitution::{CapabilityGrant, ConstitutionRules};
    use crate::moot::delegation::{
        MOOT_ACT_ACTION, MOOT_DELEGATION_DOMAIN, MootDelegationEvent, MootDelegationStore,
    };
    use insigne::delegation::{CapabilityScope, DelegationCertificate, DelegationParent, DelegationRevocation};

    let source = PlaceDirectory::in_memory(PLACE);
    let target = PlaceDirectory::in_memory(PLACE);
    let out = MootDelegationStore::in_memory(PLACE).with_directory(source.clone());
    let incoming = MootDelegationStore::in_memory(PLACE).with_directory(target.clone());
    let (b, list, device) = docs(B, true, PLACE);
    let present = source.present(&b, list, device).await.unwrap().unwrap();
    let mut rules = ConstitutionRules::founder_only(public(1));
    rules.grant(CapabilityGrant {
        id: [7; 32], subject: public(1), path_prefix: "moot/fauna".into(),
        not_before_ms: 1, expires_at_ms: None, delegation_depth: 2,
    });
    let scope = CapabilityScope {
        domain: MOOT_DELEGATION_DOMAIN.into(), resource: PLACE.to_vec(),
        path_prefix: "moot/fauna".into(), actions: [MOOT_ACT_ACTION.into()].into(),
    };
    let grant = |subject| DelegationCertificate::new(
        DelegationParent::Root([7; 32]), b.public_key(), subject, scope.clone(),
        2, 3, None, 0, [17; 32],
    );
    let issue = |subject| MootDelegationEvent::issue_as(&b, grant(subject)).unwrap();
    assert!(out.author_listed(public(9), &b, &rules, issue(public(8))).await.is_err());
    let first = out.author_listed(public(1), &b, &rules, issue(public(8))).await.unwrap();
    assert!(!incoming.accept(&first).await.unwrap());
    assert!(incoming.operations().await.unwrap().is_empty());
    target.accept(&present).await.unwrap();
    let active = incoming.delegations(&rules).await.unwrap();
    assert!(active.covers(PLACE, &rules, public(8), "moot/fauna", 5));
    assert_eq!(active.projections(PLACE, &rules, 5)[0].issuer, public(1));
    let (a, list, device) = docs(A, false, PLACE);
    target.present(&a, list, device).await.unwrap();
    let state = incoming.delegations(&rules).await.unwrap();
    assert_eq!(state.certificate_count(), 1);
    assert!(!state.covers(PLACE, &rules, public(8), "moot/fauna", 5));
    let late = out.author_listed(public(1), &b, &rules, issue(public(9))).await.unwrap();
    assert!(incoming.accept(&late).await.is_err());
    let revoke = DelegationRevocation::new(
        grant(public(8)).id(), a.public_key(), scope.clone(), 6, [18; 32],
    );
    let event = MootDelegationEvent::revoke_as(&a, revoke).unwrap();
    incoming.author_listed(public(1), &a, &rules, event).await.unwrap();
    let state = incoming.delegations(&rules).await.unwrap();
    assert!(state.projections(PLACE, &rules, 7)[0].directly_revoked);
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
async fn records_and_workflow_wait_for_one_directory_and_reject_a_backdated_append() {
    use crate::moot::{MootEvent, MootRoster, MootStore};
    use crate::moot::workflow::{WorkflowEvent, WorkflowFact, namespace::NamespaceEvent};
    use identity::InMemoryProvider;
    let source = PlaceDirectory::in_memory(PLACE);
    let target = PlaceDirectory::in_memory(PLACE);
    let mut out = MootStore::in_memory().with_directory(source.clone());
    let mut incoming = MootStore::in_memory().with_directory(target.clone());
    let (machine, list, device) = docs(B, true, PLACE);
    let present = source.present(&machine, list, device).await.unwrap().unwrap();
    out.bind(machine.clone()).await.unwrap();
    let person = InMemoryProvider::from_seed([1; 32]);
    let event = MootEvent::Joined { name: "A writer".into(), at_ms: 40 };
    let stranger = InMemoryProvider::from_seed([2; 32]);
    assert!(out.author_for_identity(&stranger, PLACE, &event).await.is_err());
    let first = out.author_for_identity(&person, PLACE, &event).await.unwrap();
    let change = MootEvent::Workflow {
        event: WorkflowEvent::Namespace(NamespaceEvent {
            version: 1, binding: [19; 32], parents: Vec::new(), value: None, at_ms: 41,
        }),
    };
    let second = out.author_for_identity(&person, PLACE, &change).await.unwrap();
    assert_eq!(first.header.extensions.persona, Some(public(1)));
    assert_eq!(first.header.verifying_key.as_bytes(), &machine.public_key());
    assert!(MootStore::in_memory().accept(PLACE, &first).await.is_err());
    assert!(MootRoster::fold(PLACE, [&first]).members.is_empty());
    assert!(WorkflowFact::from_operation(&second).is_none());
    assert!(!incoming.accept(PLACE, &second).await.unwrap());
    assert!(!incoming.accept(PLACE, &first).await.unwrap());
    assert!(incoming.ops(PLACE).await.unwrap().is_empty());
    assert!(incoming.roster(PLACE).await.unwrap().workflow.is_empty());
    target.accept(&present).await.unwrap();
    let roster = incoming.roster(PLACE).await.unwrap();
    assert!(roster.members.contains_key(&public(1)));
    assert_eq!(roster.workflow.len(), 1);
    let fact = &roster.workflow[0];
    assert!(fact.verified_for(PLACE));
    assert_eq!(fact.by, public(1));
    let mut tampered = fact.clone();
    tampered.by = public(2);
    assert!(!tampered.authentic());
    incoming.bind(machine.clone()).await.unwrap();
    let (a, list, device) = docs(A, false, PLACE);
    target.present(&a, list, device).await.unwrap();
    let late = out.author_for_identity(&person, PLACE, &event).await.unwrap();
    assert!(incoming.accept(PLACE, &late).await.is_err());
    assert!(incoming.author_for_identity(&person, PLACE, &event).await.is_err());
    assert_eq!(incoming.roster(PLACE).await.unwrap(), roster);
}

#[tokio::test]
async fn a_catalogue_signature_needs_this_places_current_list() {
    use crate::moot::{CollectionId, CollectionRef, CollectionVersion};
    use crate::moot::workflow::discovery::{
        CatalogueAdvertisement, CatalogueAudience, SignedCatalogueAdvertisement,
    };
    let place = PlaceDirectory::in_memory(PLACE);
    let (b, list, device) = docs(B, true, PLACE);
    place.present(&b, list, device).await.unwrap();
    let before = place.snapshot().await.unwrap();
    let version = CollectionVersion::new(
        CollectionRef { moot_id: PLACE, collection_id: CollectionId([18; 32]) },
        vec![[34; 32]],
        &[],
    );
    let ad = CatalogueAdvertisement {
        version: 2,
        audience: Some(CatalogueAudience { members_of: PLACE }),
        collection: version,
        provider: public(1),
        sequence: 2,
        issued_at_ms: 1,
        expires_at_ms: 200,
        description: None,
    };
    let hint = SignedCatalogueAdvertisement::sign_listed(&b, &before, ad.clone()).unwrap();
    let roundtrip = SignedCatalogueAdvertisement::decode(&hint.encode().unwrap()).unwrap();
    assert!(roundtrip.verify(PLACE, 20, 200).is_err());
    roundtrip.verify_in(&before, PLACE, 20, 200).unwrap();
    let mut forged = roundtrip.clone();
    forged.advertisement.sequence += 1;
    assert!(forged.verify_in(&before, PLACE, 20, 200).is_err());
    let (a, list, device) = docs(A, false, PLACE);
    place.present(&a, list, device).await.unwrap();
    let after = place.snapshot().await.unwrap();
    assert!(roundtrip.verify_in(&after, PLACE, 20, 200).is_err());
    assert!(SignedCatalogueAdvertisement::sign_listed(&b, &after, ad.clone()).is_err());
    SignedCatalogueAdvertisement::sign_listed(&a, &after, ad).unwrap();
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
